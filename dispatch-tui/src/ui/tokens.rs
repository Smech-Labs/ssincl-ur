//! The tokens tab, a form that owns the keyboard: only Tab and Esc keep their console meaning.

use crate::ops::tokens::{self, Minted, ROLES, Request};
use crate::term::{self, Key};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Role,
    Sub,
    Name,
    Email,
    Days,
}

const FIELDS: [(Field, &str); 5] = [
    (Field::Role, "role"),
    (Field::Sub, "sub"),
    (Field::Name, "name"),
    (Field::Email, "email"),
    (Field::Days, "days"),
];

/// What a key did, for the shell: only Esc on an empty result leaves.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Stay,
    Quit,
}

#[derive(Default)]
pub struct Tokens {
    pub req: Request,
    cursor: usize,
    pub minted: Option<Minted>,
    pub error: Option<String>,
}

impl Tokens {
    pub fn new() -> Tokens {
        Tokens::default()
    }

    fn field(&self) -> Field {
        FIELDS[self.cursor].0
    }

    fn text(&mut self) -> Option<&mut String> {
        match self.field() {
            Field::Role => None,
            Field::Sub => Some(&mut self.req.sub),
            Field::Name => Some(&mut self.req.name),
            Field::Email => Some(&mut self.req.email),
            Field::Days => Some(&mut self.req.days),
        }
    }

    pub fn key(&mut self, k: Key, keys_dir: &std::path::Path) -> Outcome {
        match k {
            Key::Esc if self.minted.is_some() || self.error.is_some() => {
                self.minted = None;
                self.error = None;
            }
            Key::Esc => return Outcome::Quit,
            Key::Up => self.cursor = self.cursor.saturating_sub(1),
            Key::Down => self.cursor = (self.cursor + 1).min(FIELDS.len() - 1),
            Key::Enter => match tokens::mint(keys_dir, &self.req) {
                Ok(m) => {
                    self.minted = Some(m);
                    self.error = None;
                }
                Err(e) => {
                    self.minted = None;
                    self.error = Some(e.to_string());
                }
            },
            Key::Char(c) => {
                // A displayed token must always be the one the form describes.
                self.minted = None;
                self.error = None;
                if self.field() == Field::Role {
                    self.pick_role(c);
                } else {
                    self.edit(c);
                }
            }
        }
        Outcome::Stay
    }

    /// Space cycles; a role's first letter jumps to it, and pressing it
    /// again moves on to the next role sharing that letter (submitter,
    /// signer).
    fn pick_role(&mut self, c: char) {
        if c == ' ' {
            self.req.role = (self.req.role + 1) % ROLES.len();
            return;
        }
        let n = ROLES.len();
        if let Some(i) = (1..=n)
            .map(|k| (self.req.role + k) % n)
            .find(|&i| ROLES[i].1.starts_with(c))
        {
            self.req.role = i;
        }
    }

    fn edit(&mut self, c: char) {
        let Some(t) = self.text() else { return };
        match c {
            '\x7f' | '\x08' => {
                t.pop();
            }
            // Ctrl-U, as in a shell.
            '\x15' => t.clear(),
            c if !c.is_control() => t.push(c),
            _ => {}
        }
    }

    pub fn keys(&self, cols: usize) -> String {
        let role = self.field() == Field::Role;
        super::keybar(
            &[
                ("up/down", "field"),
                (
                    if role { "space/a o c v s t" } else { "type" },
                    if role { "role" } else { "edit" },
                ),
                ("enter", "mint"),
                ("^U", "clear field"),
                ("tab", "next tab"),
                (
                    "esc",
                    if self.minted.is_some() || self.error.is_some() {
                        "clear"
                    } else {
                        "quit"
                    },
                ),
            ],
            cols,
        )
    }

    pub fn frame(&self, cols: u16, _rows: u16, s: &mut String) {
        let w = (cols as usize).max(20);
        s.push_str(&term::section("mint an API token", w, term::ON_BAR));
        let (_, role_name, role_help) = ROLES[self.req.role % ROLES.len()];
        for (i, (field, label)) in FIELDS.iter().enumerate() {
            let sel = i == self.cursor;
            let (value, help) = match field {
                Field::Role => (role_name.to_string(), role_help),
                Field::Sub => (
                    self.req.sub.clone(),
                    "who it is for: a person, or the host for tester",
                ),
                Field::Name => (
                    self.req.name.clone(),
                    "commit author, needed to approve promotions",
                ),
                Field::Email => (self.req.email.clone(), "commit author email"),
                Field::Days => (
                    self.req.days.clone(),
                    "lifetime; nothing refreshes a pasted token",
                ),
            };
            // A caret on the field being typed into; the role is picked, not typed.
            let shown = if sel && *field != Field::Role {
                format!("{value}_")
            } else {
                value
            };
            let line = format!(
                "{}{}{}",
                super::cell(label, 8, term::DIM, sel),
                super::cell(&shown, 32, "", sel),
                super::cell(help, 60, term::GREY, sel),
            );
            s.push_str(&super::row(&line, w, sel));
        }
        s.push_str("\r\n");

        if let Some(e) = &self.error {
            s.push_str(&super::status_text(
                e,
                &format!("{}{}", term::BOLD, term::RED),
                w,
            ));
            s.push_str("\r\n");
        }
        if let Some(m) = &self.minted {
            s.push_str(&term::section("token", w, term::ON_BAR));
            // Unpadded and uncoloured, on its own line: whatever the
            // terminal wraps, a selection copies exactly the token.
            s.push_str(&format!("\r\n{}\r\n\r\n", m.token));
            s.push_str(&super::status_text(
                &format!(
                    "{} token for {}, valid {} days -- paste into dispatch-web's token bar",
                    m.role, m.sub, m.days
                ),
                term::GREEN,
                w,
            ));
            s.push_str("\r\n");
            if let Some(warn) = &m.warning {
                s.push_str(&super::status_text(warn, term::YELLOW, w));
                s.push_str("\r\n");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("auth.seed"), "22".repeat(32)).unwrap();
        dir
    }

    fn typed(t: &mut Tokens, dir: &std::path::Path, text: &str) {
        for c in text.chars() {
            t.key(Key::Char(c), dir);
        }
    }

    #[test]
    fn digits_and_q_are_field_input_not_console_keys() {
        let dir = keys();
        let mut t = Tokens::new();
        t.key(Key::Down, dir.path());
        typed(&mut t, dir.path(), "qa1");
        assert_eq!(t.req.sub, "qa1");
        t.key(Key::Char('\x7f'), dir.path());
        assert_eq!(t.req.sub, "qa");
        t.key(Key::Char('\x15'), dir.path());
        assert_eq!(t.req.sub, "");
    }

    #[test]
    fn a_role_is_picked_by_letter_or_cycled_by_space() {
        let dir = keys();
        let mut t = Tokens::new();
        t.key(Key::Char('t'), dir.path());
        assert_eq!(ROLES[t.req.role].1, "tester");
        t.key(Key::Char(' '), dir.path());
        assert_eq!(ROLES[t.req.role].1, "admin");
        t.key(Key::Char('z'), dir.path());
        assert_eq!(ROLES[t.req.role].1, "admin");
        t.key(Key::Char('s'), dir.path());
        assert_eq!(ROLES[t.req.role].1, "submitter");
        t.key(Key::Char('s'), dir.path());
        assert_eq!(ROLES[t.req.role].1, "signer");
        t.key(Key::Char('s'), dir.path());
        assert_eq!(ROLES[t.req.role].1, "submitter");
    }

    #[test]
    fn enter_mints_and_any_edit_withdraws_the_token() {
        let dir = keys();
        let mut t = Tokens::new();
        t.key(Key::Down, dir.path());
        typed(&mut t, dir.path(), "sofar");
        t.key(Key::Enter, dir.path());
        let token = t.minted.as_ref().unwrap().token.clone();
        let mut screen = String::new();
        t.frame(100, 40, &mut screen);
        assert!(
            screen.contains(&format!("\r\n{token}\r\n")),
            "token must sit alone on its line"
        );
        assert!(
            screen.contains("no name/email"),
            "admin without an author warns"
        );

        typed(&mut t, dir.path(), "x");
        assert!(t.minted.is_none());
    }

    #[test]
    fn esc_clears_a_result_before_it_quits() {
        let dir = keys();
        let mut t = Tokens::new();
        t.key(Key::Enter, dir.path());
        assert!(t.error.as_deref().unwrap().contains("sub is empty"));
        assert_eq!(t.key(Key::Esc, dir.path()), Outcome::Stay);
        assert!(t.error.is_none());
        assert_eq!(t.key(Key::Esc, dir.path()), Outcome::Quit);
    }

    #[test]
    fn every_text_field_takes_input_and_the_cursor_stays_on_the_form() {
        let dir = keys();
        let mut t = Tokens::new();
        t.key(Key::Up, dir.path());
        assert!(crate::ui::tests::strip_ansi(&t.keys(200)).contains("role"));
        for _ in 0..9 {
            t.key(Key::Down, dir.path());
        }
        t.key(Key::Char('\x15'), dir.path());
        typed(&mut t, dir.path(), "7");
        t.key(Key::Char('\x01'), dir.path());
        t.key(Key::Up, dir.path());
        typed(&mut t, dir.path(), "a@b");
        t.key(Key::Char('\x08'), dir.path());
        t.key(Key::Up, dir.path());
        typed(&mut t, dir.path(), "Auke");
        t.key(Key::Up, dir.path());
        typed(&mut t, dir.path(), "host1");
        assert_eq!(
            (t.req.sub.as_str(), t.req.name.as_str(), t.req.email.as_str(), t.req.days.as_str()),
            ("host1", "Auke", "a@", "7")
        );
        let k = crate::ui::tests::strip_ansi(&t.keys(200));
        assert!(k.contains("edit") && k.contains("quit"), "{k}");
        let mut f = String::new();
        t.frame(200, 40, &mut f);
        let f = crate::ui::tests::strip_ansi(&f);
        assert!(f.contains("host1_") && f.contains("Auke") && f.contains("lifetime"), "{f}");
    }

    #[test]
    fn a_refused_mint_is_drawn_and_esc_is_offered_as_clear() {
        let dir = keys();
        let mut t = Tokens::new();
        t.key(Key::Down, dir.path());
        typed(&mut t, dir.path(), "sofar");
        t.key(Key::Down, dir.path());
        t.key(Key::Down, dir.path());
        t.key(Key::Down, dir.path());
        t.key(Key::Char('\x15'), dir.path());
        typed(&mut t, dir.path(), "0");
        t.key(Key::Enter, dir.path());
        assert!(t.minted.is_none());
        let mut f = String::new();
        t.frame(200, 40, &mut f);
        let f = crate::ui::tests::strip_ansi(&f);
        assert!(f.contains("days must be a number"), "{f}");
        assert!(crate::ui::tests::strip_ansi(&t.keys(200)).contains("clear"));
    }

    #[test]
    fn esc_says_clear_for_either_result_and_quit_for_neither() {
        let dir = keys();
        let mut t = Tokens::new();
        let esc = |t: &Tokens| {
            let k = crate::ui::tests::strip_ansi(&t.keys(200));
            (k.contains(" esc  clear"), k.contains(" esc  quit"))
        };
        assert_eq!(esc(&t), (false, true));
        t.error = Some("no".to_string());
        assert_eq!(esc(&t), (true, false));
        t.error = None;
        t.key(Key::Down, dir.path());
        typed(&mut t, dir.path(), "sofar");
        t.key(Key::Enter, dir.path());
        assert!(t.minted.is_some());
        assert_eq!(esc(&t), (true, false));
    }

    #[test]
    fn the_form_shows_the_picked_role_and_a_caret_only_where_typing_goes() {
        let dir = keys();
        let mut t = Tokens::new();
        t.key(Key::Char('t'), dir.path());
        let frame = |t: &Tokens| {
            let mut f = String::new();
            t.frame(200, 40, &mut f);
            crate::ui::tests::strip_ansi(&f)
        };
        let f = frame(&t);
        assert!(f.contains("role    tester "), "{f}");
        assert!(!f.contains("tester_"), "{f}");
        t.key(Key::Down, dir.path());
        typed(&mut t, dir.path(), "host1");
        t.req.name = "Auke".to_string();
        let f = frame(&t);
        assert!(f.contains("host1_"), "{f}");
        assert!(f.contains("Auke ") && !f.contains("Auke_"), "{f}");
        assert!(!f.contains("tester_"), "{f}");
    }
}
