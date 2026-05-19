//! Operator review TUI -- the `designer review` subcommand.
//!
//! Scope (see docs/components/designer.md "Operator review TUI"):
//! pending seed suggestions only. Accept, reject, derive a deny-
//! rule from the current row, navigate, quit. Block / proposal /
//! rule-list inspection stays on `designer-mcp`.
//!
//! Layout
//! ------
//!
//! ```text
//! designer review -- N pending suggestions               (header)
//! +-------------------+ +-------------------------------+
//! | list of names     | | detail of selected row        |
//! |                   | |                               |
//! +-------------------+ +-------------------------------+
//! [hint line, or prompt when one is active]              (footer)
//! ```
//!
//! Render is intentionally simple. The event loop is synchronous,
//! single-threaded, and uses one sqlite connection. Decisions
//! persist on Enter, so quitting abruptly never loses operator
//! input.

use std::io;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::{Backend, CrosstermBackend};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use ulid::Ulid;

use crate::error::Error;
use crate::flow::{AcceptOutcome, apply_accept};
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::model::{CurationMatchType, CurationRuleKind, SuggestionState};
use crate::rows::{NewCurationRule, SeedSuggestion};
use crate::wake;

/// `decided_by` attribution recorded against every TUI-driven
/// accept/reject. Stable so journal_query can pivot on it.
pub const DECIDED_BY: &str = "tui";

/// Top-level entry. Sets up the terminal, runs the event loop,
/// always restores the terminal afterwards (even on error).
///
/// `dirs` is plumbed through so accept-class decisions can drive
/// the full side-effect choreography (recipe mutation + auto-seed
/// + wait-block) via [`crate::flow::apply_accept`]. Pass `None`
/// in unit tests; production callers (the `designer review`
/// subcommand) always pass `Some`.
pub fn run_review(journal: &Journal, dirs: Option<DataDirs>) -> Result<(), Error> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let result = event_loop(&mut terminal, journal, dirs);
    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    result
}

fn event_loop<B: Backend>(
    terminal: &mut Terminal<B>,
    journal: &Journal,
    dirs: Option<DataDirs>,
) -> Result<(), Error> {
    let mut state = AppState::load(journal, dirs)?;
    loop {
        terminal.draw(|f| render(f, &state))?;
        let evt = event::read()?;
        let Event::Key(key) = evt else { continue };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        let action = dispatch_key(&state, key);
        match action {
            Action::Quit => return Ok(()),
            Action::None => continue,
            other => apply_action(&mut state, other, journal)?,
        }
    }
}

/// In-memory model the TUI renders from. Re-loaded from the
/// journal after every committed decision so the selection stays
/// pinned to a real, still-pending row.
pub struct AppState {
    pending: Vec<SeedSuggestion>,
    selected: usize,
    prompt: Option<Prompt>,
    flash: Option<String>,
    /// `Some` in production (the `designer review` binary path);
    /// `None` in unit tests that don't need the full flow.
    dirs: Option<DataDirs>,
}

impl AppState {
    pub fn load(journal: &Journal, dirs: Option<DataDirs>) -> Result<Self, Error> {
        let pending = journal.list_suggestions_by_state(SuggestionState::Pending)?;
        Ok(Self {
            pending,
            selected: 0,
            prompt: None,
            flash: None,
            dirs,
        })
    }

    fn refresh(&mut self, journal: &Journal) -> Result<(), Error> {
        let prev_idx = self.selected;
        self.pending = journal.list_suggestions_by_state(SuggestionState::Pending)?;
        // Keep the cursor on the same ordinal position (or the
        // last row if the previous selection was removed by the
        // commit).
        self.selected = if self.pending.is_empty() {
            0
        } else if prev_idx >= self.pending.len() {
            self.pending.len() - 1
        } else {
            prev_idx
        };
        Ok(())
    }

    pub fn current(&self) -> Option<&SeedSuggestion> {
        self.pending.get(self.selected)
    }
}

/// Active prompt at the bottom of the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prompt {
    Accept { note: String },
    Reject { note: String },
    DenyMatchType,
    DenyPattern { match_type: CurationMatchType, input: String },
    DenyReason {
        match_type: CurationMatchType,
        pattern: String,
        input: String,
    },
}

/// Pure result of dispatching a keypress against the current
/// state. Side effects (journal writes) happen in `apply_action`,
/// not here -- so the dispatcher is straightforward to unit-test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    MoveUp,
    MoveDown,
    BeginAccept,
    BeginReject,
    BeginDeny,
    AppendChar(char),
    Backspace,
    SelectMatchType(CurationMatchType),
    ConfirmPrompt,
    CancelPrompt,
}

/// Map a keypress to an action given the current state. Pure --
/// no journal access, no terminal state.
pub fn dispatch_key(state: &AppState, key: KeyEvent) -> Action {
    // Esc cancels any active prompt; otherwise it's ignored.
    if key.code == KeyCode::Esc {
        return if state.prompt.is_some() {
            Action::CancelPrompt
        } else {
            Action::None
        };
    }

    if let Some(prompt) = &state.prompt {
        // While a prompt is active, every keypress is interpreted
        // in prompt context; navigation/global keys are inert.
        return match prompt {
            Prompt::DenyMatchType => match key.code {
                KeyCode::Char('e') => Action::SelectMatchType(CurationMatchType::Exact),
                KeyCode::Char('p') => Action::SelectMatchType(CurationMatchType::Prefix),
                KeyCode::Char('s') => Action::SelectMatchType(CurationMatchType::Substring),
                _ => Action::None,
            },
            _ => match key.code {
                KeyCode::Enter => Action::ConfirmPrompt,
                KeyCode::Backspace => Action::Backspace,
                KeyCode::Char(c) => Action::AppendChar(c),
                _ => Action::None,
            },
        };
    }

    // No prompt active -- global keymap.
    match key.code {
        KeyCode::Char('q') => Action::Quit,
        KeyCode::Char('j') | KeyCode::Down => Action::MoveDown,
        KeyCode::Char('k') | KeyCode::Up => Action::MoveUp,
        KeyCode::Char('a') if state.current().is_some() => Action::BeginAccept,
        KeyCode::Char('r') if state.current().is_some() => Action::BeginReject,
        KeyCode::Char('d') if state.current().is_some() => Action::BeginDeny,
        _ => Action::None,
    }
}

/// Apply a dispatched action: mutate state, write the journal on
/// confirm-class actions, set a flash message. Quit is handled by
/// the event loop directly.
pub fn apply_action(
    state: &mut AppState,
    action: Action,
    journal: &Journal,
) -> Result<(), Error> {
    match action {
        Action::None | Action::Quit => {}
        Action::MoveUp => {
            if state.selected > 0 {
                state.selected -= 1;
            }
        }
        Action::MoveDown => {
            if state.selected + 1 < state.pending.len() {
                state.selected += 1;
            }
        }
        Action::BeginAccept => {
            state.prompt = Some(Prompt::Accept { note: String::new() });
            state.flash = None;
        }
        Action::BeginReject => {
            state.prompt = Some(Prompt::Reject { note: String::new() });
            state.flash = None;
        }
        Action::BeginDeny => {
            state.prompt = Some(Prompt::DenyMatchType);
            state.flash = None;
        }
        Action::SelectMatchType(mt) => {
            // Pre-fill the pattern with the current suggestion's
            // name -- operator typically just hits Enter when the
            // exact-match form is what they want.
            let default = state.current().map(|s| s.name.clone()).unwrap_or_default();
            state.prompt = Some(Prompt::DenyPattern {
                match_type: mt,
                input: default,
            });
        }
        Action::AppendChar(c) => {
            if let Some(p) = state.prompt.as_mut() {
                match p {
                    Prompt::Accept { note } | Prompt::Reject { note } => note.push(c),
                    Prompt::DenyPattern { input, .. } => input.push(c),
                    Prompt::DenyReason { input, .. } => input.push(c),
                    Prompt::DenyMatchType => {}
                }
            }
        }
        Action::Backspace => {
            if let Some(p) = state.prompt.as_mut() {
                match p {
                    Prompt::Accept { note } | Prompt::Reject { note } => {
                        note.pop();
                    }
                    Prompt::DenyPattern { input, .. } => {
                        input.pop();
                    }
                    Prompt::DenyReason { input, .. } => {
                        input.pop();
                    }
                    Prompt::DenyMatchType => {}
                }
            }
        }
        Action::CancelPrompt => {
            state.prompt = None;
            state.flash = Some("cancelled".into());
        }
        Action::ConfirmPrompt => match state.prompt.take() {
            Some(Prompt::Accept { note }) => {
                if let Some(sug) = state.current().cloned() {
                    let note_opt = if note.is_empty() { None } else { Some(note.as_str()) };
                    let dirs_ref = state.dirs.as_ref();
                    let r = apply_accept(journal, dirs_ref, &sug.id, DECIDED_BY, note_opt, false);
                    state.flash = Some(match r {
                        Ok(outcome) => {
                            // Best-effort wake; failure is silent
                            // because designer's loop polls anyway.
                            if let Some(d) = state.dirs.as_ref() {
                                let _ = wake::wake_designer(&d.pid_path);
                            }
                            flash_for_accept(&sug.name, &outcome)
                        }
                        Err(e) => format!("accept failed: {e}"),
                    });
                    state.refresh(journal)?;
                }
            }
            Some(Prompt::Reject { note }) => {
                if let Some(sug) = state.current().cloned() {
                    let note_opt = if note.is_empty() { None } else { Some(note.as_str()) };
                    let r = journal.reject_suggestion(&sug.id, DECIDED_BY, note_opt);
                    state.flash = Some(match r {
                        Ok(_) => format!("rejected {}", sug.name),
                        Err(e) => format!("reject failed: {e}"),
                    });
                    state.refresh(journal)?;
                }
            }
            Some(Prompt::DenyPattern { match_type, input }) => {
                if input.is_empty() {
                    state.flash = Some("deny pattern empty; cancelled".into());
                } else {
                    state.prompt = Some(Prompt::DenyReason {
                        match_type,
                        pattern: input,
                        input: String::new(),
                    });
                }
            }
            Some(Prompt::DenyReason {
                match_type,
                pattern,
                input,
            }) => {
                let reason = if input.is_empty() {
                    "(operator-authored via designer review)".to_string()
                } else {
                    input
                };
                let slug = slug_for(match_type, &pattern);
                let r = journal.insert_curation_rule(&NewCurationRule {
                    slug: slug.clone(),
                    kind: CurationRuleKind::Deny,
                    match_type,
                    pattern: pattern.clone(),
                    reason,
                    created_by: DECIDED_BY.into(),
                });
                state.flash = Some(match r {
                    Ok((_, retro)) => format!(
                        "rule {} added; retroactively rejected {} pending",
                        slug, retro
                    ),
                    Err(e) => format!("rule insert failed: {e}"),
                });
                state.refresh(journal)?;
            }
            Some(Prompt::DenyMatchType) | None => {}
        },
    }
    Ok(())
}

/// Build a one-line operator-facing summary of an accept outcome.
/// Shown in the footer flash slot so operators see the side
/// effects (recipe mutation, auto-seed, wait-block) at a glance.
fn flash_for_accept(name: &str, outcome: &AcceptOutcome) -> String {
    let mut bits: Vec<String> = vec![format!("accepted {}", name)];
    if outcome.target_mutated_id.is_some() {
        bits.push("recipe mutated".into());
    } else if let Some(reason) = outcome.mutation_skipped_reason {
        bits.push(format!("no recipe mutation ({reason})"));
    }
    if outcome.seeded_target_id.is_some() {
        bits.push("seeded new target".into());
    } else if let Some(reason) = outcome.seed_skipped_reason {
        bits.push(format!("no seed ({reason})"));
    }
    if outcome.waiting_block_id.is_some() {
        bits.push("wait-block opened".into());
    }
    bits.join("; ")
}

/// Build a unique-per-session deny-rule slug from a match_type +
/// pattern. Deterministic up to the trailing 4-char ULID
/// disambiguator; the disambiguator keeps repeated denies of the
/// same family from colliding on the `slug UNIQUE` constraint.
pub fn slug_for(match_type: CurationMatchType, pattern: &str) -> String {
    let sanitized = sanitize_for_slug(pattern);
    let kind_word = match match_type {
        CurationMatchType::Exact => "exact",
        CurationMatchType::Prefix => "prefix",
        CurationMatchType::Substring => "substring",
    };
    let suffix = &Ulid::new().to_string()[22..26];
    format!("deny-{kind_word}-{sanitized}-{suffix}")
}

fn sanitize_for_slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_dash = false;
    for c in s.chars() {
        let lc = c.to_ascii_lowercase();
        if lc.is_ascii_alphanumeric() {
            out.push(lc);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').chars().take(24).collect()
}

// ---- rendering ----

fn render(f: &mut ratatui::Frame<'_>, state: &AppState) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(area);

    let header_text = format!(
        "designer review -- {} pending suggestion{}",
        state.pending.len(),
        if state.pending.len() == 1 { "" } else { "s" }
    );
    f.render_widget(Paragraph::new(header_text), chunks[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(chunks[1]);

    let items: Vec<ListItem> = state
        .pending
        .iter()
        .map(|s| ListItem::new(s.name.clone()))
        .collect();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("pending"))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut list_state = ListState::default();
    if !state.pending.is_empty() {
        list_state.select(Some(state.selected));
    }
    f.render_stateful_widget(list, body[0], &mut list_state);

    let detail = detail_lines(state.current());
    f.render_widget(
        Paragraph::new(detail)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title("detail")),
        body[1],
    );

    f.render_widget(Paragraph::new(footer_text(state)), chunks[2]);
}

fn detail_lines(sug: Option<&SeedSuggestion>) -> String {
    let Some(s) = sug else { return "(no pending suggestions)".into() };
    let attempt = s
        .source_attempt_id
        .as_ref()
        .map(|a| a.as_str().to_string())
        .unwrap_or_else(|| "(none)".into());
    let closure = s
        .closure_id
        .as_ref()
        .map(|c| c.as_str().to_string())
        .unwrap_or_else(|| "(none)".into());
    let version = s.version.as_deref().unwrap_or("(none)");
    format!(
        "name:       {name}\n\
         confidence: {conf}\n\
         source:     {src}\n\
         version:    {ver}\n\
         closure:    {clo}\n\
         attempt:    {att}\n\
         created:    {created}\n\
         \n\
         detail:\n  {detail}",
        name = s.name,
        conf = s.confidence.as_str(),
        src = s.source_kind.as_str(),
        ver = version,
        clo = closure,
        att = attempt,
        created = s.created_at,
        detail = s.detail,
    )
}

fn footer_text(state: &AppState) -> String {
    if let Some(p) = &state.prompt {
        return prompt_footer(p);
    }
    if let Some(flash) = &state.flash {
        return format!("[{}]  j/k move  a accept  r reject  d deny-rule  q quit", flash);
    }
    "j/k move  a accept  r reject  d deny-rule  q quit".into()
}

fn prompt_footer(p: &Prompt) -> String {
    match p {
        Prompt::Accept { note } => format!("accept note (Enter to confirm, Esc cancel): {note}_"),
        Prompt::Reject { note } => format!("reject note (Enter to confirm, Esc cancel): {note}_"),
        Prompt::DenyMatchType => {
            "deny-rule match type:  [e]xact  [p]refix  [s]ubstring  (Esc cancel)".into()
        }
        Prompt::DenyPattern { match_type, input } => format!(
            "deny pattern ({}) (Enter to continue, Esc cancel): {input}_",
            match match_type {
                CurationMatchType::Exact => "exact",
                CurationMatchType::Prefix => "prefix",
                CurationMatchType::Substring => "substring",
            }
        ),
        Prompt::DenyReason { input, .. } => {
            format!("deny reason (Enter to commit, Esc cancel): {input}_")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::SuggestionId;
    use crate::model::SuggestionConfidence;
    use crate::rows::NewSeedSuggestion;

    fn open() -> Journal {
        Journal::open_in_memory().unwrap()
    }

    fn add_pending(j: &Journal, name: &str) -> SuggestionId {
        j.insert_suggestion(&NewSeedSuggestion {
            name: name.into(),
            detail: format!("auto-seeded from m4's build_deps.needed (test {name})"),
            source_kind: crate::model::SuggestionSource::ClosureExpand,
            source_attempt_id: None,
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id: None,
        })
        .unwrap()
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, crossterm::event::KeyModifiers::NONE)
    }

    // ---- slug generation ----

    #[test]
    fn slug_for_prefix_uses_kind_word_and_pattern() {
        let s = slug_for(CurationMatchType::Prefix, "qt");
        assert!(s.starts_with("deny-prefix-qt-"), "got {s}");
        // 4-char ULID suffix tail.
        let tail = s.rsplit('-').next().unwrap();
        assert_eq!(tail.len(), 4);
    }

    #[test]
    fn slug_sanitizes_non_alnum_to_dashes() {
        let s = sanitize_for_slug("--systemd!!shim");
        // Leading/trailing dashes stripped; internal runs collapsed.
        assert_eq!(s, "systemd-shim");
    }

    #[test]
    fn slug_lowercases_and_truncates() {
        let s = sanitize_for_slug("VeryLongPatternNameThatExceedsTheCap_seriously_yes");
        assert!(s.chars().all(|c| !c.is_uppercase()));
        assert!(s.len() <= 24);
    }

    #[test]
    fn slug_for_two_calls_collide_resistant() {
        // Two calls with identical inputs differ in the ULID
        // disambiguator -- otherwise repeated denies of the same
        // family would trip the slug UNIQUE constraint.
        let a = slug_for(CurationMatchType::Prefix, "qt");
        let b = slug_for(CurationMatchType::Prefix, "qt");
        assert_ne!(a, b);
    }

    // ---- key dispatch (pure) ----

    #[test]
    fn dispatch_q_quits_when_no_prompt() {
        let j = open();
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('q'))), Action::Quit);
    }

    #[test]
    fn dispatch_j_k_moves_when_pending_nonempty() {
        let j = open();
        add_pending(&j, "a");
        add_pending(&j, "b");
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('j'))), Action::MoveDown);
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('k'))), Action::MoveUp);
    }

    #[test]
    fn dispatch_arrow_keys_alias_j_k() {
        let j = open();
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(dispatch_key(&state, key(KeyCode::Up)),   Action::MoveUp);
        assert_eq!(dispatch_key(&state, key(KeyCode::Down)), Action::MoveDown);
    }

    #[test]
    fn dispatch_a_r_d_inert_when_empty_list() {
        let j = open();
        let state = AppState::load(&j, None).unwrap();
        for k in ['a', 'r', 'd'] {
            assert_eq!(dispatch_key(&state, key(KeyCode::Char(k))), Action::None,
                "key {k:?} should be inert with no current suggestion");
        }
    }

    #[test]
    fn dispatch_a_r_d_begin_prompts_when_current_present() {
        let j = open();
        add_pending(&j, "qtbase");
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('a'))), Action::BeginAccept);
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('r'))), Action::BeginReject);
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('d'))), Action::BeginDeny);
    }

    #[test]
    fn dispatch_in_accept_prompt_routes_chars_to_append() {
        let j = open();
        add_pending(&j, "qtbase");
        let mut state = AppState::load(&j, None).unwrap();
        state.prompt = Some(Prompt::Accept { note: String::new() });
        assert_eq!(
            dispatch_key(&state, key(KeyCode::Char('y'))),
            Action::AppendChar('y')
        );
        assert_eq!(dispatch_key(&state, key(KeyCode::Backspace)), Action::Backspace);
        assert_eq!(dispatch_key(&state, key(KeyCode::Enter)), Action::ConfirmPrompt);
        // Esc cancels.
        assert_eq!(dispatch_key(&state, key(KeyCode::Esc)), Action::CancelPrompt);
    }

    #[test]
    fn dispatch_deny_match_type_prompt_only_takes_e_p_s() {
        let j = open();
        add_pending(&j, "qtbase");
        let mut state = AppState::load(&j, None).unwrap();
        state.prompt = Some(Prompt::DenyMatchType);
        assert_eq!(
            dispatch_key(&state, key(KeyCode::Char('e'))),
            Action::SelectMatchType(CurationMatchType::Exact)
        );
        assert_eq!(
            dispatch_key(&state, key(KeyCode::Char('p'))),
            Action::SelectMatchType(CurationMatchType::Prefix)
        );
        assert_eq!(
            dispatch_key(&state, key(KeyCode::Char('s'))),
            Action::SelectMatchType(CurationMatchType::Substring)
        );
        // Anything else is inert.
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('x'))), Action::None);
        assert_eq!(dispatch_key(&state, key(KeyCode::Enter)),     Action::None);
    }

    // ---- apply_action mutates state and journal ----

    #[test]
    fn confirm_accept_promotes_suggestion_and_refreshes() {
        let j = open();
        let id = add_pending(&j, "readline");
        let mut state = AppState::load(&j, None).unwrap();
        // Begin accept, append a note, confirm.
        apply_action(&mut state, Action::BeginAccept, &j).unwrap();
        for c in "looks ok".chars() {
            apply_action(&mut state, Action::AppendChar(c), &j).unwrap();
        }
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();
        // Journal: the row is now accepted.
        let got = j.get_suggestion(&id).unwrap().unwrap();
        assert_eq!(got.state, SuggestionState::Accepted);
        assert_eq!(got.decided_by.as_deref(), Some(DECIDED_BY));
        assert_eq!(got.decision_note.as_deref(), Some("looks ok"));
        // State: pending list now empty.
        assert!(state.pending.is_empty());
        assert!(state.prompt.is_none());
        assert!(state.flash.as_deref().unwrap().starts_with("accepted"));
    }

    #[test]
    fn confirm_accept_without_note_uses_none() {
        let j = open();
        let id = add_pending(&j, "readline");
        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::BeginAccept, &j).unwrap();
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();
        let got = j.get_suggestion(&id).unwrap().unwrap();
        assert_eq!(got.state, SuggestionState::Accepted);
        assert!(got.decision_note.is_none());
    }

    #[test]
    fn confirm_reject_with_empty_pending_list_is_inert() {
        // Pressing 'r' when the list is empty never begins a
        // prompt (dispatch_key returns None); apply_action on a
        // None action does nothing.
        let j = open();
        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::None, &j).unwrap();
        assert!(state.prompt.is_none());
    }

    #[test]
    fn confirm_deny_rule_commits_after_match_type_pattern_reason() {
        let j = open();
        let _ = add_pending(&j, "qtbase");
        let mut state = AppState::load(&j, None).unwrap();

        apply_action(&mut state, Action::BeginDeny, &j).unwrap();
        assert_eq!(state.prompt, Some(Prompt::DenyMatchType));

        apply_action(&mut state, Action::SelectMatchType(CurationMatchType::Prefix), &j).unwrap();
        // Pattern pre-filled with the current name; replace it
        // with "qt" by backspacing then typing.
        for _ in 0..6 {
            apply_action(&mut state, Action::Backspace, &j).unwrap();
        }
        for c in "qt".chars() {
            apply_action(&mut state, Action::AppendChar(c), &j).unwrap();
        }
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();

        // Now in DenyReason; type a reason and confirm.
        for c in "no qt".chars() {
            apply_action(&mut state, Action::AppendChar(c), &j).unwrap();
        }
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();

        // Rule lands; the original pending row got auto-rejected
        // retroactively (qtbase matches prefix "qt").
        let rules = j.list_curation_rules(None).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].pattern, "qt");
        assert_eq!(rules[0].match_type, CurationMatchType::Prefix);
        assert_eq!(rules[0].reason, "no qt");
        assert_eq!(rules[0].created_by, DECIDED_BY);
        assert!(state.flash.as_deref().unwrap().contains("retroactively rejected 1"));
        assert!(state.pending.is_empty(), "qtbase moved to rejected");
    }

    #[test]
    fn deny_rule_empty_pattern_cancels_gracefully() {
        let j = open();
        let _ = add_pending(&j, "qtbase");
        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::BeginDeny, &j).unwrap();
        apply_action(&mut state, Action::SelectMatchType(CurationMatchType::Exact), &j).unwrap();
        // Backspace through the pre-filled pattern, leaving it empty.
        for _ in 0..("qtbase".len() + 1) {
            apply_action(&mut state, Action::Backspace, &j).unwrap();
        }
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();
        assert!(state.prompt.is_none());
        assert!(state.flash.as_deref().unwrap().contains("empty"));
        assert!(j.list_curation_rules(None).unwrap().is_empty());
    }

    #[test]
    fn cancel_prompt_clears_prompt_and_does_not_commit() {
        let j = open();
        let id = add_pending(&j, "qtbase");
        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::BeginAccept, &j).unwrap();
        for c in "wait no".chars() {
            apply_action(&mut state, Action::AppendChar(c), &j).unwrap();
        }
        apply_action(&mut state, Action::CancelPrompt, &j).unwrap();
        assert!(state.prompt.is_none());
        let got = j.get_suggestion(&id).unwrap().unwrap();
        assert_eq!(got.state, SuggestionState::Pending);
    }

    #[test]
    fn move_up_at_top_pins_to_zero() {
        let j = open();
        add_pending(&j, "a");
        add_pending(&j, "b");
        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::MoveUp, &j).unwrap();
        assert_eq!(state.selected, 0);
    }

    #[test]
    fn move_down_at_bottom_pins_to_last() {
        let j = open();
        add_pending(&j, "a");
        add_pending(&j, "b");
        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::MoveDown, &j).unwrap(); // 0 -> 1
        apply_action(&mut state, Action::MoveDown, &j).unwrap(); // 1 -> 1 (clamped)
        assert_eq!(state.selected, 1);
    }

    #[test]
    fn refresh_pins_to_last_when_prior_selection_removed() {
        let j = open();
        add_pending(&j, "a");
        let id_b = add_pending(&j, "b");
        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::MoveDown, &j).unwrap();
        assert_eq!(state.selected, 1);
        // Reject b out-of-band; refresh should clamp.
        j.reject_suggestion(&id_b, "test", None).unwrap();
        state.refresh(&j).unwrap();
        // Only "a" left.
        assert_eq!(state.pending.len(), 1);
        assert_eq!(state.selected, 0);
    }

    // ---- footer/render helpers (string-shape sanity) ----

    #[test]
    fn footer_default_lists_keybindings() {
        let j = open();
        let state = AppState::load(&j, None).unwrap();
        let footer = footer_text(&state);
        assert!(footer.contains("a accept"));
        assert!(footer.contains("r reject"));
        assert!(footer.contains("d deny-rule"));
        assert!(footer.contains("q quit"));
    }

    #[test]
    fn footer_under_prompt_shows_prompt_text() {
        let j = open();
        let mut state = AppState::load(&j, None).unwrap();
        state.prompt = Some(Prompt::DenyMatchType);
        let f = footer_text(&state);
        assert!(f.contains("[e]xact"));
        assert!(f.contains("[p]refix"));
        assert!(f.contains("[s]ubstring"));
    }

    #[test]
    fn detail_lines_empty_message_when_no_current() {
        assert_eq!(detail_lines(None), "(no pending suggestions)");
    }

    #[test]
    fn detail_lines_render_all_fields() {
        let j = open();
        let _id = add_pending(&j, "readline");
        let state = AppState::load(&j, None).unwrap();
        let d = detail_lines(state.current());
        assert!(d.contains("name:       readline"));
        assert!(d.contains("source:     closure_expand"));
        assert!(d.contains("confidence: high"));
    }

    // ---- accept-via-TUI drives the full flow ----

    fn write_minimal_recipe(root: &std::path::Path, name: &str) -> std::path::PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[package]\nname = \"{name}\"\nversion = \"1.0\"\n\n\
                 [source]\nupstream = \"https://example.com/{name}.tar.gz\"\n\n\
                 [build_deps]\nneeded = []\n"
            ),
        )
        .unwrap();
        std::fs::write(dir.join("sources.toml"), "sources = []\n").unwrap();
        std::fs::create_dir_all(dir.join("patches")).unwrap();
        std::fs::write(dir.join("patches/series"), "").unwrap();
        dir
    }

    #[test]
    fn accept_via_tui_with_dirs_mutates_recipe_and_opens_wait_block() {
        // The whole point of the refactor: an accept driven by
        // the TUI must trigger the same downstream choreography
        // as an accept driven by the MCP tool. This test asserts
        // recipe-mutation + auto-seed + wait-block all happen in
        // a single Action::ConfirmPrompt cycle.
        use crate::layout::{DataDirs, init_data_dir};
        use crate::rows::{NewAttempt, NewClosure, NewTarget};

        let j = open();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path());
        init_data_dir(&dirs).unwrap();
        let recipe_root = tmp.path().join("src");
        std::fs::create_dir_all(&recipe_root).unwrap();
        let m4_dir = write_minimal_recipe(&recipe_root, "m4");

        let c = j.insert_closure(&NewClosure {
            name: "stage1".into(),
            spec_path: "/tmp/stage1.toml".into(),
        }).unwrap();
        let m4_target = j.insert_target(&NewTarget {
            closure_id: c.clone(),
            name: "m4".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: Some(m4_dir.to_str().unwrap().into()),
        }).unwrap();
        let attempt = j.insert_attempt(&NewAttempt {
            target_id: m4_target.clone(),
            parent_id: None,
            recipe_path: m4_dir.to_str().unwrap().into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: Some("default".into()),
        }).unwrap();
        j.attempt_finish(
            &attempt,
            crate::model::AttemptVerdict::FailCompile,
            None,
            None,
        ).unwrap();

        // Suggestion with a real source_attempt_id so the parent
        // resolution path activates.
        let sid = j.insert_suggestion(&crate::rows::NewSeedSuggestion {
            name: "readline".into(),
            detail: "manifest-scan".into(),
            source_kind: crate::model::SuggestionSource::ClosureExpand,
            source_attempt_id: Some(attempt),
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id: None,
        }).unwrap();

        let mut state = AppState::load(&j, Some(dirs)).unwrap();
        apply_action(&mut state, Action::BeginAccept, &j).unwrap();
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();

        // The accept itself is durable.
        let got = j.get_suggestion(&sid).unwrap().unwrap();
        assert_eq!(got.state, SuggestionState::Accepted);
        assert_eq!(got.decided_by.as_deref(), Some(DECIDED_BY));

        // m4's target now points at a freshly-cloned candidate dir
        // (recipe mutation step).
        let m4_after = j.get_target(&m4_target).unwrap().unwrap();
        let new_path = m4_after.recipe_path.as_deref().expect("mutated path");
        assert_ne!(new_path, m4_dir.to_str().unwrap(),
            "target.recipe_path should have been re-pointed");
        let toml_text = std::fs::read_to_string(
            std::path::Path::new(new_path).join("recipe.toml"),
        ).unwrap();
        assert!(toml_text.contains("readline"),
            "new recipe should list readline in build_deps");

        // readline is now a seeded pending target in the same closure.
        let readline_targets = j
            .conn()
            .prepare("SELECT id FROM targets WHERE closure_id = ?1 AND name = 'readline'")
            .unwrap()
            .query_map(rusqlite::params![&c], |row| row.get::<_, crate::id::TargetId>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(readline_targets.len(), 1);

        // m4 ended up Blocked (waiting on readline).
        assert_eq!(m4_after.state, crate::model::TargetState::Blocked);

        // Flash mentions the side effects.
        let flash = state.flash.as_deref().unwrap();
        assert!(flash.contains("recipe mutated"), "flash was {flash:?}");
        assert!(flash.contains("seeded new target"), "flash was {flash:?}");
        assert!(flash.contains("wait-block opened"), "flash was {flash:?}");
    }

    #[test]
    fn accept_via_tui_without_dirs_only_flips_state() {
        // The unit-test path: AppState::load(&j, None) -- the TUI
        // tests that don't care about side effects continue to
        // exercise only the accept. flow::apply_accept's
        // mutation-skipped path produces a graceful flash.
        let j = open();
        let id = add_pending(&j, "readline");
        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::BeginAccept, &j).unwrap();
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();
        let got = j.get_suggestion(&id).unwrap().unwrap();
        assert_eq!(got.state, SuggestionState::Accepted);
        let flash = state.flash.as_deref().unwrap();
        assert!(flash.starts_with("accepted readline"), "{flash}");
        // No data dir, no parent attempt -> nothing else fires.
        assert!(flash.contains("no recipe mutation"), "{flash}");
    }

    #[test]
    fn flash_for_accept_summarises_full_outcome() {
        // Direct test of the formatter: the helper composes a
        // semicolon-separated breadcrumb of which side effects
        // actually ran.
        let outcome = AcceptOutcome {
            suggestion: crate::rows::SeedSuggestion {
                id: crate::id::SuggestionId::from("x"),
                name: "readline".into(),
                detail: "".into(),
                source_kind: crate::model::SuggestionSource::ClosureExpand,
                source_attempt_id: None,
                confidence: SuggestionConfidence::High,
                state: SuggestionState::Accepted,
                version: None,
                closure_id: None,
                created_at: "".into(),
                decided_at: None,
                decided_by: None,
                decision_note: None,
            },
            target_mutated_id: Some(crate::id::TargetId::from("t")),
            new_recipe_path: Some("/p".into()),
            new_target_state: Some(crate::model::TargetState::Blocked),
            mutation_skipped_reason: None,
            seeded_target_id: Some(crate::id::TargetId::from("y")),
            seed_skipped_reason: None,
            waiting_block_id: Some(crate::id::BlockId::from("b")),
            wait_skipped_reason: None,
        };
        let s = flash_for_accept("readline", &outcome);
        assert!(s.contains("accepted readline"));
        assert!(s.contains("recipe mutated"));
        assert!(s.contains("seeded new target"));
        assert!(s.contains("wait-block opened"));
    }
}
