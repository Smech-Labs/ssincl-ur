//! The look every urlinux console shares: colour bands, keycaps, tables.
//!
//! Master copy: ur-project dispatch-tui/src/style.rs. live-install and
//! ur-test-tui carry copies, less the helpers each never draws with; change
//! this one, then copy it over. The rules are in docs/design/tui-style.md.
//!
//! Std only, and every function returns lines without a terminator, so the
//! same file serves a tool that builds a String and one that builds a Vec.

pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[2m";
pub const REVERSE: &str = "\x1b[7m";
pub const RED: &str = "\x1b[31m";
pub const GREEN: &str = "\x1b[32m";
pub const YELLOW: &str = "\x1b[33m";
pub const CYAN: &str = "\x1b[36m";
pub const GREY: &str = "\x1b[90m";

/// Background fills. Blocks are delineated by bands of colour rather than
/// by drawn borders, so a console reads as panels instead of ASCII art.
/// The vocabulary is four fills and nothing else:
///
/// - [`ON_BAR`]    a block boundary: section headings, inactive tabs
/// - [`ON_SEL`]    where you are: the active tab, the selected row
/// - [`ON_WARN`]   a decision waiting on you: the confirm heading
/// - [`ON_DANGER`] armed to do something irreversible
pub const ON_BAR: &str = "\x1b[100m\x1b[97m";
pub const ON_SEL: &str = "\x1b[44m\x1b[97m";
pub const ON_WARN: &str = "\x1b[43m\x1b[30m";
pub const ON_DANGER: &str = "\x1b[41m\x1b[97m";
/// A keycap. Light, so a key reads as a thing to press next to the darker
/// bands that are only scenery.
pub const ON_KEY: &str = "\x1b[47m\x1b[30m";

/// Columns of indent on unpainted content, so text lines up under the
/// bands above it.
pub const MARGIN: usize = 2;

/// The margin on both sides of a line.
pub const MARGINS: usize = MARGIN * 2;

/// Printable width, ignoring SGR escapes. A line carrying colour is longer
/// than it looks, and padding on `str::len` shears every column after it.
pub fn visible_len(s: &str) -> usize {
    let mut n = 0;
    let mut next = 0;
    for (i, _) in s.char_indices() {
        if i < next {
            continue;
        }
        match sgr_len(&s[i..]) {
            Some(len) => next = i + len,
            None => n += 1,
        }
    }
    n
}

/// The first `n` printable characters, colour preserved. Truncating a
/// coloured string by bytes would cut an escape in half and leave the rest
/// of the screen painted. Only SGR passes: any other escape is data that
/// would move the cursor, retitle the window or write the clipboard, so its
/// ESC is drawn as `?`. Any other control character becomes a space: a
/// stray CR or tab from a device model string moves the cursor, and the
/// frame never lines up again.
pub fn take_visible(s: &str, n: usize) -> String {
    let mut out = String::new();
    let mut seen = 0;
    let mut next = 0;
    for (i, c) in s.char_indices() {
        if i < next {
            continue;
        }
        if let Some(len) = sgr_len(&s[i..]) {
            next = i + len;
            out.push_str(&s[i..next]);
            continue;
        }
        if seen == n {
            break;
        }
        out.push(match c {
            '\x1b' => '?',
            c if c.is_control() => ' ',
            c => c,
        });
        seen += 1;
    }
    out
}

/// Byte length of the `ESC [ <digits and ;> m` that `s` starts with.
fn sgr_len(s: &str) -> Option<usize> {
    let body = s.strip_prefix("\x1b[")?;
    let params = body.bytes().take_while(|b| b.is_ascii_digit() || *b == b';').count();
    (body.as_bytes().get(params) == Some(&b'm')).then_some(2 + params + 1)
}

/// Untrusted text made inert for a terminal: every control character,
/// C0, DEL and C1, becomes `?`. A file name, a unit description or an HTTP
/// body goes through this before it is mixed with this file's own escapes,
/// after which nothing can tell the two apart.
pub fn plain(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// Cut to `n` characters, marking the cut with `~` so a truncated name is
/// never mistaken for a whole one.
pub fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    s.chars().take(n.saturating_sub(1)).collect::<String>() + "~"
}

/// Word-wrap plain text to `width`. A word longer than the width overflows
/// its own line rather than being split; the pane clips it.
///
/// Refusals are long on purpose -- they name the remedy -- so truncating
/// them mid-sentence throws away the half that says what to do.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return vec![text.to_string()];
    }
    let mut out = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if line.is_empty() {
            line = word.to_string();
        } else if line.chars().count() + 1 + word.chars().count() <= width {
            line.push(' ');
            line.push_str(word);
        } else {
            out.push(std::mem::take(&mut line));
            line = word.to_string();
        }
    }
    if !line.is_empty() {
        out.push(line);
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

/// A full-width line painted with `style`.
///
/// Padded out to the terminal width so the fill reaches the right edge: a
/// band that stops at the end of its text reads as a highlight on the
/// words, not as a boundary across the pane.
///
/// `inner` must not contain a RESET -- one would end the fill mid-line.
/// Callers that colour their own content pass it plain and let the fill
/// carry the colour.
pub fn fill(inner: &str, cols: usize, style: &str) -> String {
    painted(inner, cols, style, " ")
}

fn painted(inner: &str, cols: usize, style: &str, lead: &str) -> String {
    let room = cols.saturating_sub(MARGINS);
    let body = take_visible(inner, room);
    let pad = room - visible_len(&body);
    let lead = take_visible(lead, cols.min(MARGIN));
    format!(
        "{style}{lead}{}{body}{}{}{RESET}",
        " ".repeat(cols.min(MARGIN) - lead.len()),
        " ".repeat(pad),
        " ".repeat(cols.saturating_sub(MARGIN).min(MARGIN))
    )
}

/// A block heading: the title, upper-cased, in a band across the pane.
pub fn section(title: &str, cols: usize, style: &str) -> String {
    fill(&title.to_uppercase(), cols, style)
}

/// An unpainted content line, indented to the margin and clipped to the
/// terminal. Unlike [`fill`] this one may carry colour of its own.
pub fn line(inner: &str, cols: usize) -> String {
    format!(
        "{}{}{RESET}",
        " ".repeat(MARGIN.min(cols)),
        take_visible(inner, cols.saturating_sub(MARGINS))
    )
}

/// One list or table row. The selected one is a band across the whole pane
/// in the same fill the active tab uses -- "where you are" looks the same
/// everywhere -- with a `>` in its margin for a terminal that shows no
/// colour, such as a serial console on a dumb VT.
pub fn row(inner: &str, cols: usize, sel: bool) -> String {
    if sel {
        painted(inner, cols, ON_SEL, ">")
    } else {
        line(inner, cols)
    }
}

/// The top line: the tool's name in bold, and one grey fact about where it
/// is pointed on the right. The right side is what a narrow terminal loses.
pub fn title(name: &str, right: &str, cols: usize) -> String {
    let title = format!("{BOLD}{name}{RESET}");
    let right = format!("{GREY}{right}{RESET}");
    let gap = cols
        .saturating_sub(MARGINS + visible_len(&title) + visible_len(&right))
        .max(1);
    line(&format!("{title}{}{right}", " ".repeat(gap)), cols)
}

/// A strip of chips: tabs, or the steps of a wizard. The active one takes
/// the "where you are" fill, the rest the neutral band, so the strip reads
/// as a row of places and the current one matches the selected row.
pub fn chips(names: &[(&str, bool)], cols: usize) -> String {
    let mut strip = String::new();
    for (name, active) in names {
        let style = if *active {
            format!("{BOLD}{ON_SEL}")
        } else {
            ON_BAR.to_string()
        };
        strip.push_str(&format!("{style} {name} {RESET} "));
    }
    line(&strip, cols)
}

/// A button, as a chip. Focus is marked in the text as well as the fill,
/// `> label <`, so it survives a terminal without colour. `style` is the
/// fill when focused: [`ON_SEL`] normally, [`ON_DANGER`] for the button
/// that destroys something.
pub fn button(label: &str, focused: bool, style: &str) -> String {
    if focused {
        format!("{BOLD}{style}> {label} <{RESET}")
    } else {
        format!("{ON_BAR}  {label}  {RESET}")
    }
}

/// The key line, as `KEY action` pairs, wrapped rather than clipped: on a
/// first launch the bindings are the only discoverable part of the
/// interface, and an eighty-column terminal must not lose the one that
/// quits. Keycaps rather than bare letters, so they read as buttons.
pub fn keybar(keys: &[(&str, &str)], cols: usize) -> Vec<String> {
    let room = cols.saturating_sub(MARGINS).max(8);
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    let mut used = 0;
    for (k, action) in keys {
        // " k " as a cap, a space, then the action.
        let width = k.chars().count() + action.chars().count() + 3;
        if !line.is_empty() && used + 3 + width > room {
            lines.push(std::mem::take(&mut line));
            used = 0;
        }
        if !line.is_empty() {
            line.push_str("   ");
            used += 3;
        }
        line.push_str(&format!("{BOLD}{ON_KEY} {k} {RESET}{CYAN} {action}{RESET}"));
        used += width;
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
        .into_iter()
        .map(|l| format!("{}{l}", " ".repeat(MARGIN)))
        .collect()
}

/// A status line: wrapped to the terminal, indented to the margin, and
/// coloured. Wrapped rather than truncated because a refusal names the
/// remedy, and the half a truncation eats is the half that says what to do.
pub fn status(text: &str, colour: &str, cols: usize) -> Vec<String> {
    wrap(text, cols.saturating_sub(MARGINS).max(8))
        .into_iter()
        .map(|l| format!("{}{colour}{}{RESET}", " ".repeat(MARGIN), plain(&l)))
        .collect()
}

/// The table palette, used identically by every column of every table:
///
/// - grey    absent, or does not apply here ("-", "off")
/// - green   healthy ("ready", "ok", "on")
/// - yellow  wants a decision ("unkeyed", a live job count)
/// - red     broken ("unloaded", "missing")
/// - plain   data with no health meaning (names, sizes)
///
/// One table cell: truncated, padded, then coloured -- in that order.
/// `{:<22}` counts the characters of an SGR escape, so colouring before
/// padding pads to the wrong column and the table shears.
///
/// A selected row is one band, so its cells are drawn plain: a per-cell
/// RESET would punch holes in the highlight.
pub fn cell(text: &str, w: usize, colour: &str, sel: bool) -> String {
    let padded = format!("{:<w$}", trunc(text, w), w = w);
    if sel || colour.is_empty() {
        padded
    } else {
        format!("{colour}{padded}{RESET}")
    }
}

/// A cell whose absence is meaningful: a grey `-`, the same on every table.
pub fn opt_cell(v: Option<&str>, w: usize, sel: bool) -> String {
    match v {
        Some(t) => cell(t, w, "", sel),
        None => cell("-", w, GREY, sel),
    }
}

/// A yes/no cell: the affirmative carries `colour`, the negative is grey
/// like any other absent value.
pub fn flag_cell(on: bool, yes: &str, no: &str, w: usize, colour: &str, sel: bool) -> String {
    if on {
        cell(yes, w, colour, sel)
    } else {
        cell(no, w, GREY, sel)
    }
}

/// A table's header line. Dim throughout, so the data reads above it.
pub fn head(cols: &[(&str, usize)]) -> String {
    let mut s = String::from(DIM);
    for (i, (name, w)) in cols.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{:<w$}", trunc(name, *w), w = *w));
    }
    s.push_str(RESET);
    s
}

/// A progress bar `width` columns wide, `label` after it: `[####    ] 3/8`.
/// Clamped at both ends, so a count that overshoots its total never draws
/// past the bracket.
pub fn bar(fraction: f64, label: &str, width: usize) -> String {
    let inner = width.saturating_sub(label.chars().count() + 3).max(4);
    let fraction = if fraction.is_nan() {
        0.0
    } else {
        fraction.clamp(0.0, 1.0)
    };
    let filled = ((fraction * inner as f64).round() as usize).min(inner);
    format!(
        "[{}{}] {label}",
        "#".repeat(filled),
        " ".repeat(inner - filled)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for c2 in chars.by_ref() {
                    if c2.is_ascii_alphabetic() {
                        break;
                    }
                }
                continue;
            }
            out.push(c);
        }
        out
    }

    #[test]
    fn visible_len_ignores_colour() {
        assert_eq!(visible_len("abc"), 3);
        assert_eq!(visible_len(&format!("{BOLD}abc{RESET}")), 3);
        assert_eq!(visible_len(&format!("{ON_SEL} 1 signing {RESET}")), 11);
    }

    #[test]
    fn take_visible_keeps_escapes_and_counts_only_printables() {
        let s = format!("{RED}abcdef{RESET}");
        let t = take_visible(&s, 3);
        assert_eq!(visible_len(&t), 3);
        assert!(t.starts_with(RED), "the colour must survive: {t:?}");
    }

    #[test]
    fn a_control_character_is_drawn_as_a_space() {
        assert_eq!(take_visible("a\rb\tc", 10), "a b c");
    }

    #[test]
    fn plain_leaves_no_control_character() {
        assert_eq!(plain("a\x1b[2Jb\x1b]0;x\x07c\u{9b}d\x7f\n"), "a?[2Jb?]0;x?c?d??");
        assert_eq!(plain("pkgs/ok-1.0"), "pkgs/ok-1.0");
    }

    /// Only SGR is ours. Anything else that starts with ESC came from data
    /// and would clear the screen, move the cursor or set the title.
    #[test]
    fn take_visible_passes_only_sgr() {
        let s = format!("{GREEN}ok{RESET} \x1b[2J\x1b[H\x1b]0;pwned\x07\x1b[?25l");
        let t = take_visible(&s, 80);
        assert!(t.starts_with(&format!("{GREEN}ok{RESET}")), "{t:?}");
        assert_eq!(t.matches('\x1b').count(), 2, "{t:?}");
        assert_eq!(visible_len(&t), visible_len(&s));
        assert_eq!(visible_len(&t), t.chars().count() - GREEN.len() - RESET.len());
    }

    #[test]
    fn an_sgr_is_zero_width_and_a_bare_esc_is_not() {
        assert_eq!(visible_len("\x1b[m"), 0);
        assert_eq!(visible_len("\x1b[1;31mx"), 1);
        assert_eq!(visible_len("\x1b"), 1);
        assert_eq!(visible_len("\x1b[2J"), 4);
        assert_eq!(take_visible("\x1b[31", 9), "?[31");
    }

    #[test]
    fn a_status_line_carries_no_escape_from_its_text() {
        let lines = status("refused: \x1b]52;c;ZXZpbA==\x07 \x1b[1A done", RED, 80);
        for l in &lines {
            assert_eq!(strip(l).chars().filter(|c| c.is_control()).count(), 0, "{l:?}");
            assert_eq!(l.matches('\x1b').count(), 2, "{l:?}");
        }
    }

    #[test]
    fn trunc_marks_the_cut() {
        assert_eq!(trunc("abcdef", 4), "abc~");
        assert_eq!(trunc("abc", 4), "abc");
    }

    /// A band has to reach the right edge whatever it contains. One that
    /// stops early reads as a highlight on the text rather than as the
    /// boundary of a block, which is the whole job these do.
    #[test]
    fn a_fill_and_a_selected_row_always_span_the_terminal() {
        for w in [20usize, 40, 80, 200] {
            for inner in ["", "topology", &"x".repeat(500)] {
                assert_eq!(visible_len(&fill(inner, w, ON_BAR)), w, "fill at {w}");
                assert_eq!(visible_len(&row(inner, w, true)), w, "row at {w}");
            }
        }
    }

    #[test]
    fn the_selected_row_is_marked_without_colour_too() {
        assert!(strip(&row("sda", 40, true)).starts_with("> sda"));
        assert!(strip(&row("sda", 40, false)).starts_with("  sda"));
    }

    #[test]
    fn a_section_heading_is_upper_case() {
        assert!(section("topology", 40, ON_BAR).contains("TOPOLOGY"));
    }

    #[test]
    fn an_unpainted_line_stays_inside_the_terminal() {
        let l = line(&format!("{GREEN}{}{RESET}", "x".repeat(500)), 40);
        assert!(visible_len(&l) <= 40);
    }

    #[test]
    fn the_title_keeps_the_name_and_loses_the_right_side_first() {
        let t = strip(&title("live-install", "/run/very/long/socket/path", 24));
        assert!(t.starts_with("  live-install"), "{t:?}");
        assert!(t.chars().count() <= 24);
    }

    #[test]
    fn a_focused_button_says_so_in_text() {
        assert_eq!(strip(&button("Erase", true, ON_DANGER)), "> Erase <");
        assert_eq!(strip(&button("Erase", false, ON_DANGER)), "  Erase  ");
    }

    #[test]
    fn the_keys_wrap_rather_than_losing_the_one_that_quits() {
        let keys = [
            ("up/down", "move"),
            ("enter", "open"),
            ("r", "refresh"),
            ("q", "quit"),
        ];
        let lines = keybar(&keys, 30);
        assert!(lines.len() > 1);
        assert!(lines.iter().all(|l| visible_len(l) <= 30), "{lines:?}");
        assert!(strip(lines.last().unwrap()).contains("q  quit"));
    }

    #[test]
    fn wrap_breaks_on_words_and_keeps_every_one() {
        let text = "the daemon refuses to delete a live floor and override does not bypass it";
        let lines = wrap(text, 20);
        assert!(lines.len() > 1);
        for l in &lines {
            assert!(l.chars().count() <= 20, "{l:?}");
        }
        assert_eq!(lines.join(" "), text, "wrapping must not lose a word");
    }

    #[test]
    fn wrap_of_empty_text_is_one_empty_line() {
        assert_eq!(wrap("", 10), vec![String::new()]);
    }

    #[test]
    fn a_word_longer_than_the_width_gets_its_own_line() {
        let lines = wrap("a /very/long/path/that/does/not/fit b", 10);
        assert!(
            lines.iter().any(|l| l.contains("/very/long/path")),
            "{lines:?}"
        );
    }

    #[test]
    fn cells_pad_before_colouring_and_a_selected_row_is_plain() {
        let c = cell("ok", 6, GREEN, false);
        assert_eq!(visible_len(&c), 6);
        assert!(c.starts_with(GREEN));
        assert_eq!(cell("ok", 6, GREEN, true), "ok    ");
        assert_eq!(strip(&opt_cell(None, 3, false)), "-  ");
    }

    #[test]
    fn the_bar_is_bounded_and_honest_at_both_ends() {
        for f in [-1.0, 0.0, 0.5, 1.0, 7.0, f64::NAN] {
            let b = bar(f, "50%", 30);
            assert_eq!(b.chars().count(), 30, "{b:?}");
        }
        assert!(bar(0.0, "", 10).starts_with("[    "));
        assert!(bar(1.0, "", 10).starts_with("[####"));
    }

    #[test]
    fn narrow_widths_do_not_panic_or_overflow() {
        for w in 0..6 {
            assert!(visible_len(&fill("content", w, ON_BAR)) <= w.max(MARGIN * 2));
            let _ = section("t", w, ON_BAR);
            let _ = row("content", w, true);
            let _ = line("content", w);
            let _ = title("x", "y", w);
            let _ = chips(&[("a", true)], w);
            let _ = keybar(&[("q", "quit")], w);
            let _ = status("text", RED, w);
        }
    }

    #[test]
    fn plain_text_counts_every_character() {
        assert_eq!(visible_len("abc"), 3);
        assert_eq!(take_visible("abc", 2), "ab");
        assert_eq!(take_visible(&format!("ab{RED}c"), 2), format!("ab{RED}"));
    }

    #[test]
    fn the_title_gap_fills_the_width_exactly() {
        assert_eq!(
            title("abc", "cd", 14),
            format!("  {BOLD}abc{RESET}     {GREY}cd{RESET}{RESET}")
        );
    }

    fn cap(k: &str, a: &str) -> String {
        format!("{BOLD}{ON_KEY} {k} {RESET}{CYAN} {a}{RESET}")
    }

    #[test]
    fn the_keybar_wraps_at_exactly_the_room_it_has() {
        let keys = [("q", "quit"), ("r", "run")];
        assert_eq!(keybar(&keys, 22), [format!("  {}   {}", cap("q", "quit"), cap("r", "run"))]);
        assert_eq!(
            keybar(&keys, 21),
            [format!("  {}", cap("q", "quit")), format!("  {}", cap("r", "run"))]
        );
        let three = [("q", "quit"), ("r", "run"), ("x", "y")];
        assert_eq!(keybar(&three, 30).len(), 1);
        assert_eq!(keybar(&three, 29).len(), 2);
    }

    #[test]
    fn a_status_wraps_inside_both_margins() {
        assert_eq!(
            status("aaaa bbbbbb", RED, 14),
            [format!("  {RED}aaaa{RESET}"), format!("  {RED}bbbbbb{RESET}")]
        );
        assert_eq!(status("aaaa bbbbbb", RED, 15), [format!("  {RED}aaaa bbbbbb{RESET}")]);
    }

    #[test]
    fn a_flag_cell_greys_the_negative() {
        assert_eq!(flag_cell(true, "on", "off", 4, GREEN, false), format!("{GREEN}on  {RESET}"));
        assert_eq!(flag_cell(false, "on", "off", 4, GREEN, false), format!("{GREY}off {RESET}"));
    }

    #[test]
    fn a_header_separates_columns_with_one_space() {
        assert_eq!(head(&[("ab", 3), ("cdef", 3)]), format!("{DIM}ab  cd~{RESET}"));
    }
}
