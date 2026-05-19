//! Operator review TUI -- the `designer review` subcommand.
//!
//! Scope (see docs/components/designer.md "Operator review TUI"):
//! pending seed suggestions and pending promotion proposals,
//! merged into one chronological list. Accept / reject act on
//! either kind; deny-rule derivation is suggestion-only; withdraw
//! is proposal-only. Block / rule-list inspection stays on
//! `designer-mcp`.
//!
//! Layout
//! ------
//!
//! ```text
//! designer review -- N pending (S sug / P prop)          (header)
//! +-------------------+ +-------------------------------+
//! | [sug]  name       | | detail of selected row        |
//! | [prop] target     | | (shape depends on row kind)   |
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
use crate::model::{CurationMatchType, CurationRuleKind, ProposalState, SuggestionState};
use crate::rows::{Attempt, NewCurationRule, Proposal, SeedSuggestion, Target};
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

/// Unified review-feed item. Suggestions and proposals are merged
/// into one chronologically-ordered list; the row kind dictates
/// which decisions apply.
#[derive(Debug, Clone)]
pub enum ReviewItem {
    Suggestion(SeedSuggestion),
    Proposal(ProposalView),
}

/// Pending proposal plus the snapshots the detail view needs.
/// Target / attempt rows may legitimately be missing from a
/// healthy journal (e.g. mid-test fixtures); the TUI tolerates
/// that and surfaces it in the detail panel.
#[derive(Debug, Clone)]
pub struct ProposalView {
    pub proposal: Proposal,
    pub target: Option<Target>,
    pub attempt: Option<Attempt>,
}

impl ReviewItem {
    pub fn created_at(&self) -> &str {
        match self {
            ReviewItem::Suggestion(s) => &s.created_at,
            ReviewItem::Proposal(p) => &p.proposal.created_at,
        }
    }

    /// Display label used in the left-hand list. The `[sug]` /
    /// `[prop]` tag is the at-a-glance hint operators use to
    /// predict which keybindings apply to the current row.
    pub fn label(&self) -> String {
        match self {
            ReviewItem::Suggestion(s) => format!("[sug]  {}", s.name),
            ReviewItem::Proposal(p) => {
                let name = p
                    .target
                    .as_ref()
                    .map(|t| t.name.as_str())
                    .unwrap_or("(unknown target)");
                format!("[prop] {}", name)
            }
        }
    }

    pub fn is_suggestion(&self) -> bool {
        matches!(self, ReviewItem::Suggestion(_))
    }

    pub fn is_proposal(&self) -> bool {
        matches!(self, ReviewItem::Proposal(_))
    }
}

fn load_items(journal: &Journal) -> Result<Vec<ReviewItem>, Error> {
    let mut items: Vec<ReviewItem> = Vec::new();
    for s in journal.list_suggestions_by_state(SuggestionState::Pending)? {
        items.push(ReviewItem::Suggestion(s));
    }
    for p in journal.list_proposals_by_state(ProposalState::Pending)? {
        let target = journal.get_target(&p.target_id)?;
        let attempt = journal.get_attempt(&p.winning_attempt_id)?;
        items.push(ReviewItem::Proposal(ProposalView {
            proposal: p,
            target,
            attempt,
        }));
    }
    items.sort_by(|a, b| a.created_at().cmp(b.created_at()));
    Ok(items)
}

/// In-memory model the TUI renders from. Re-loaded from the
/// journal after every committed decision so the selection stays
/// pinned to a real, still-pending row.
pub struct AppState {
    items: Vec<ReviewItem>,
    selected: usize,
    prompt: Option<Prompt>,
    flash: Option<String>,
    /// `Some` in production (the `designer review` binary path);
    /// `None` in unit tests that don't need the full flow.
    dirs: Option<DataDirs>,
}

impl AppState {
    pub fn load(journal: &Journal, dirs: Option<DataDirs>) -> Result<Self, Error> {
        let items = load_items(journal)?;
        Ok(Self {
            items,
            selected: 0,
            prompt: None,
            flash: None,
            dirs,
        })
    }

    fn refresh(&mut self, journal: &Journal) -> Result<(), Error> {
        let prev_idx = self.selected;
        self.items = load_items(journal)?;
        // Keep the cursor on the same ordinal position (or the
        // last row if the previous selection was removed by the
        // commit).
        self.selected = if self.items.is_empty() {
            0
        } else if prev_idx >= self.items.len() {
            self.items.len() - 1
        } else {
            prev_idx
        };
        Ok(())
    }

    pub fn current(&self) -> Option<&ReviewItem> {
        self.items.get(self.selected)
    }

    fn suggestion_count(&self) -> usize {
        self.items.iter().filter(|i| i.is_suggestion()).count()
    }

    fn proposal_count(&self) -> usize {
        self.items.iter().filter(|i| i.is_proposal()).count()
    }
}

/// Active prompt at the bottom of the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prompt {
    Accept { note: String },
    Reject { note: String },
    Withdraw { note: String },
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
    BeginWithdraw,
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
        // Deny-rule curation is suggestion-only; the rule scope is
        // names emitted by the manifest-scan / closure-expand
        // pipeline, not promotion outcomes.
        KeyCode::Char('d') if state.current().is_some_and(ReviewItem::is_suggestion) => {
            Action::BeginDeny
        }
        // Withdraw is proposal-only; it's the soft-revoke verb
        // (Approved/Rejected are the strong ones).
        KeyCode::Char('w') if state.current().is_some_and(ReviewItem::is_proposal) => {
            Action::BeginWithdraw
        }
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
            if state.selected + 1 < state.items.len() {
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
        Action::BeginWithdraw => {
            state.prompt = Some(Prompt::Withdraw { note: String::new() });
            state.flash = None;
        }
        Action::SelectMatchType(mt) => {
            // Pre-fill the pattern with the current suggestion's
            // name -- operator typically just hits Enter when the
            // exact-match form is what they want. (BeginDeny is
            // gated to suggestion rows, so this only triggers on
            // ReviewItem::Suggestion.)
            let default = state
                .current()
                .and_then(|i| match i {
                    ReviewItem::Suggestion(s) => Some(s.name.clone()),
                    ReviewItem::Proposal(_) => None,
                })
                .unwrap_or_default();
            state.prompt = Some(Prompt::DenyPattern {
                match_type: mt,
                input: default,
            });
        }
        Action::AppendChar(c) => {
            if let Some(p) = state.prompt.as_mut() {
                match p {
                    Prompt::Accept { note }
                    | Prompt::Reject { note }
                    | Prompt::Withdraw { note } => note.push(c),
                    Prompt::DenyPattern { input, .. } => input.push(c),
                    Prompt::DenyReason { input, .. } => input.push(c),
                    Prompt::DenyMatchType => {}
                }
            }
        }
        Action::Backspace => {
            if let Some(p) = state.prompt.as_mut() {
                match p {
                    Prompt::Accept { note }
                    | Prompt::Reject { note }
                    | Prompt::Withdraw { note } => {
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
                let note_opt = if note.is_empty() { None } else { Some(note.as_str()) };
                match state.current().cloned() {
                    Some(ReviewItem::Suggestion(sug)) => {
                        let dirs_ref = state.dirs.as_ref();
                        let r = apply_accept(
                            journal, dirs_ref, &sug.id, DECIDED_BY, note_opt, false,
                        );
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
                    Some(ReviewItem::Proposal(pv)) => {
                        let label = pv
                            .target
                            .as_ref()
                            .map(|t| t.name.clone())
                            .unwrap_or_else(|| pv.proposal.id.as_str().to_string());
                        let r = journal.decide_proposal(
                            &pv.proposal.id,
                            ProposalState::Approved,
                            DECIDED_BY,
                            note_opt,
                        );
                        state.flash = Some(match r {
                            Ok(_) => {
                                if let Some(d) = state.dirs.as_ref() {
                                    let _ = wake::wake_designer(&d.pid_path);
                                }
                                format!("approved proposal for {label}")
                            }
                            Err(e) => format!("approve failed: {e}"),
                        });
                        state.refresh(journal)?;
                    }
                    None => {}
                }
            }
            Some(Prompt::Reject { note }) => {
                let note_opt = if note.is_empty() { None } else { Some(note.as_str()) };
                match state.current().cloned() {
                    Some(ReviewItem::Suggestion(sug)) => {
                        let r = journal.reject_suggestion(&sug.id, DECIDED_BY, note_opt);
                        state.flash = Some(match r {
                            Ok(_) => format!("rejected {}", sug.name),
                            Err(e) => format!("reject failed: {e}"),
                        });
                        state.refresh(journal)?;
                    }
                    Some(ReviewItem::Proposal(pv)) => {
                        let label = pv
                            .target
                            .as_ref()
                            .map(|t| t.name.clone())
                            .unwrap_or_else(|| pv.proposal.id.as_str().to_string());
                        let r = journal.decide_proposal(
                            &pv.proposal.id,
                            ProposalState::Rejected,
                            DECIDED_BY,
                            note_opt,
                        );
                        state.flash = Some(match r {
                            Ok(_) => {
                                if let Some(d) = state.dirs.as_ref() {
                                    let _ = wake::wake_designer(&d.pid_path);
                                }
                                format!("rejected proposal for {label}")
                            }
                            Err(e) => format!("reject failed: {e}"),
                        });
                        state.refresh(journal)?;
                    }
                    None => {}
                }
            }
            Some(Prompt::Withdraw { note }) => {
                let note_opt = if note.is_empty() { None } else { Some(note.as_str()) };
                if let Some(ReviewItem::Proposal(pv)) = state.current().cloned() {
                    let label = pv
                        .target
                        .as_ref()
                        .map(|t| t.name.clone())
                        .unwrap_or_else(|| pv.proposal.id.as_str().to_string());
                    let r = journal.decide_proposal(
                        &pv.proposal.id,
                        ProposalState::Withdrawn,
                        DECIDED_BY,
                        note_opt,
                    );
                    state.flash = Some(match r {
                        Ok(_) => {
                            if let Some(d) = state.dirs.as_ref() {
                                let _ = wake::wake_designer(&d.pid_path);
                            }
                            format!("withdrew proposal for {label}")
                        }
                        Err(e) => format!("withdraw failed: {e}"),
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

    let sug_n = state.suggestion_count();
    let prop_n = state.proposal_count();
    let header_text = format!(
        "designer review -- {} pending ({} sug / {} prop)",
        state.items.len(),
        sug_n,
        prop_n,
    );
    f.render_widget(Paragraph::new(header_text), chunks[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(chunks[1]);

    let items: Vec<ListItem> = state
        .items
        .iter()
        .map(|i| ListItem::new(i.label()))
        .collect();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("pending"))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut list_state = ListState::default();
    if !state.items.is_empty() {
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

fn detail_lines(item: Option<&ReviewItem>) -> String {
    match item {
        None => "(no pending suggestions or proposals)".into(),
        Some(ReviewItem::Suggestion(s)) => suggestion_detail(s),
        Some(ReviewItem::Proposal(p)) => proposal_detail(p),
    }
}

fn suggestion_detail(s: &SeedSuggestion) -> String {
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
        "kind:       suggestion\n\
         name:       {name}\n\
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

fn proposal_detail(p: &ProposalView) -> String {
    let target_name = p
        .target
        .as_ref()
        .map(|t| t.name.as_str())
        .unwrap_or("(target missing)");
    let target_state = p
        .target
        .as_ref()
        .map(|t| t.state.as_str())
        .unwrap_or("(none)");
    let upstream = p
        .target
        .as_ref()
        .map(|t| t.upstream.as_str())
        .unwrap_or("(none)");
    let verdict = p
        .attempt
        .as_ref()
        .and_then(|a| a.verdict.as_ref())
        .map(|v| v.as_str())
        .unwrap_or("(none)");
    let recipe_path = p
        .attempt
        .as_ref()
        .map(|a| a.recipe_path.as_str())
        .unwrap_or("(none)");
    let run_id = p
        .attempt
        .as_ref()
        .and_then(|a| a.run_id.as_deref())
        .unwrap_or("(none)");
    let finished = p
        .attempt
        .as_ref()
        .and_then(|a| a.finished_at.as_deref())
        .unwrap_or("(none)");
    format!(
        "kind:       proposal\n\
         target:     {tname}  ({tstate})\n\
         upstream:   {up}\n\
         attempt:    {aid}\n\
         verdict:    {ver}\n\
         recipe:     {rp}\n\
         run:        {run}\n\
         finished:   {fin}\n\
         created:    {created}\n\
         \n\
         rationale:\n  {rat}",
        tname = target_name,
        tstate = target_state,
        up = upstream,
        aid = p.proposal.winning_attempt_id.as_str(),
        ver = verdict,
        rp = recipe_path,
        run = run_id,
        fin = finished,
        created = p.proposal.created_at,
        rat = p.proposal.rationale,
    )
}

fn footer_text(state: &AppState) -> String {
    if let Some(p) = &state.prompt {
        return prompt_footer(p);
    }
    let hints = hints_for(state.current());
    match &state.flash {
        Some(flash) => format!("[{flash}]  {hints}"),
        None => hints,
    }
}

/// Build the footer hint string. The action verbs adapt to the
/// current row's kind so operators see only the bindings that
/// actually fire.
fn hints_for(item: Option<&ReviewItem>) -> String {
    match item {
        None => "j/k move  q quit".into(),
        Some(ReviewItem::Suggestion(_)) => {
            "j/k move  a accept  r reject  d deny-rule  q quit".into()
        }
        Some(ReviewItem::Proposal(_)) => {
            "j/k move  a approve  r reject  w withdraw  q quit".into()
        }
    }
}

fn prompt_footer(p: &Prompt) -> String {
    match p {
        Prompt::Accept { note } => {
            format!("accept/approve note (Enter to confirm, Esc cancel): {note}_")
        }
        Prompt::Reject { note } => format!("reject note (Enter to confirm, Esc cancel): {note}_"),
        Prompt::Withdraw { note } => {
            format!("withdraw note (Enter to confirm, Esc cancel): {note}_")
        }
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
        assert!(state.items.is_empty());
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
        assert!(state.items.is_empty(), "qtbase moved to rejected");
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
        assert_eq!(state.items.len(), 1);
        assert_eq!(state.selected, 0);
    }

    // ---- footer/render helpers (string-shape sanity) ----

    #[test]
    fn footer_default_lists_keybindings_when_suggestion_focused() {
        let j = open();
        add_pending(&j, "readline");
        let state = AppState::load(&j, None).unwrap();
        let footer = footer_text(&state);
        assert!(footer.contains("a accept"));
        assert!(footer.contains("r reject"));
        assert!(footer.contains("d deny-rule"));
        assert!(footer.contains("q quit"));
    }

    #[test]
    fn footer_with_empty_list_only_shows_movement_and_quit() {
        let j = open();
        let state = AppState::load(&j, None).unwrap();
        let footer = footer_text(&state);
        // No row, no decision verbs.
        assert!(!footer.contains("a accept"));
        assert!(!footer.contains("a approve"));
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
        assert_eq!(detail_lines(None), "(no pending suggestions or proposals)");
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

    // ---- proposal-side TUI flow ----

    /// Build a journal with one pending proposal for a target
    /// named `target_name`. Returns (proposal_id, target_id).
    fn seed_pending_proposal(
        j: &Journal,
        target_name: &str,
    ) -> (crate::id::ProposalId, crate::id::TargetId) {
        use crate::rows::{NewAttempt, NewClosure, NewProposal, NewTarget};
        let c = j
            .insert_closure(&NewClosure {
                name: "stage1".into(),
                spec_path: "/tmp/stage1.toml".into(),
            })
            .unwrap();
        let t = j
            .insert_target(&NewTarget {
                closure_id: c,
                name: target_name.into(),
                upstream: format!("https://example.com/{target_name}.tar.gz"),
                topo_rank: 0,
                recipe_path: Some(format!("/tmp/{target_name}")),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: format!("/tmp/{target_name}"),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: Some("default".into()),
            })
            .unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None)
            .unwrap();
        let p = j
            .propose_promotion(&NewProposal {
                target_id: t.clone(),
                winning_attempt_id: a,
                rationale: format!("clean pass for {target_name}"),
            })
            .unwrap();
        (p, t)
    }

    #[test]
    fn load_merges_suggestions_and_proposals_by_created_at() {
        let j = open();
        add_pending(&j, "readline");
        seed_pending_proposal(&j, "m4");
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(state.items.len(), 2);
        assert_eq!(state.suggestion_count(), 1);
        assert_eq!(state.proposal_count(), 1);
    }

    #[test]
    fn label_prefixes_distinguish_kinds() {
        let j = open();
        add_pending(&j, "readline");
        seed_pending_proposal(&j, "m4");
        let state = AppState::load(&j, None).unwrap();
        let labels: Vec<String> = state.items.iter().map(|i| i.label()).collect();
        assert!(labels.iter().any(|l| l == "[sug]  readline"));
        assert!(labels.iter().any(|l| l == "[prop] m4"));
    }

    #[test]
    fn dispatch_d_inert_on_proposal_row_w_active() {
        // 'd' (deny-rule) is suggestion-only; 'w' (withdraw) is
        // proposal-only. The keymap must gate strictly on row kind
        // so muscle-memory never fires the wrong verb.
        let j = open();
        seed_pending_proposal(&j, "m4");
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('d'))), Action::None);
        assert_eq!(
            dispatch_key(&state, key(KeyCode::Char('w'))),
            Action::BeginWithdraw
        );
        // a/r still active.
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('a'))), Action::BeginAccept);
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('r'))), Action::BeginReject);
    }

    #[test]
    fn dispatch_w_inert_on_suggestion_row() {
        let j = open();
        add_pending(&j, "readline");
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('w'))), Action::None);
    }

    #[test]
    fn confirm_accept_on_proposal_approves_and_wakes_off() {
        // No DataDirs -> no wake attempt, but the journal flip
        // must still happen. Approve does not mutate the target.
        let j = open();
        let (pid, tid) = seed_pending_proposal(&j, "m4");
        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::BeginAccept, &j).unwrap();
        for c in "lgtm".chars() {
            apply_action(&mut state, Action::AppendChar(c), &j).unwrap();
        }
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();

        let got = j.get_proposal(&pid).unwrap().unwrap();
        assert_eq!(got.state, ProposalState::Approved);
        assert_eq!(got.decided_by.as_deref(), Some(DECIDED_BY));
        assert_eq!(got.decision_note.as_deref(), Some("lgtm"));
        // Approve leaves the target alone; promotion is the dispatch
        // UI's job, not the TUI's.
        let t = j.get_target(&tid).unwrap().unwrap();
        // The target was constructed in TargetState::Pending and
        // never advanced -- so it's still Pending. The key assertion
        // is that approve didn't *reset* it to anything weird.
        assert_eq!(t.state, crate::model::TargetState::Pending);
        assert!(state.items.is_empty(), "proposal moved out of pending");
        let flash = state.flash.as_deref().unwrap();
        assert!(flash.starts_with("approved proposal for m4"), "{flash}");
    }

    #[test]
    fn confirm_reject_on_proposal_returns_target_to_building() {
        // decide_proposal(Rejected) flips the parent target back
        // to Pending so designer's loop tries another mutation.
        let j = open();
        let (pid, tid) = seed_pending_proposal(&j, "m4");
        // Bump the target into Proposed manually so the reset path
        // has somewhere to come *from* (mirrors the production state
        // after a successful attempt is promoted to proposal).
        j.advance_target_state(&tid, crate::model::TargetState::Proposed)
            .unwrap();

        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::BeginReject, &j).unwrap();
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();

        let got = j.get_proposal(&pid).unwrap().unwrap();
        assert_eq!(got.state, ProposalState::Rejected);
        let t = j.get_target(&tid).unwrap().unwrap();
        assert_eq!(t.state, crate::model::TargetState::Pending);
        let flash = state.flash.as_deref().unwrap();
        assert!(flash.starts_with("rejected proposal for m4"), "{flash}");
    }

    #[test]
    fn confirm_withdraw_on_proposal_marks_withdrawn_and_leaves_target() {
        let j = open();
        let (pid, tid) = seed_pending_proposal(&j, "m4");
        j.advance_target_state(&tid, crate::model::TargetState::Proposed)
            .unwrap();

        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::BeginWithdraw, &j).unwrap();
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();

        let got = j.get_proposal(&pid).unwrap().unwrap();
        assert_eq!(got.state, ProposalState::Withdrawn);
        // Withdraw is a soft revoke -- target state unchanged.
        let t = j.get_target(&tid).unwrap().unwrap();
        assert_eq!(t.state, crate::model::TargetState::Proposed);
        let flash = state.flash.as_deref().unwrap();
        assert!(flash.starts_with("withdrew proposal for m4"), "{flash}");
    }

    #[test]
    fn footer_on_proposal_row_shows_approve_and_withdraw() {
        let j = open();
        seed_pending_proposal(&j, "m4");
        let state = AppState::load(&j, None).unwrap();
        let footer = footer_text(&state);
        assert!(footer.contains("a approve"));
        assert!(footer.contains("r reject"));
        assert!(footer.contains("w withdraw"));
        assert!(!footer.contains("deny-rule"));
    }

    #[test]
    fn proposal_detail_renders_target_and_attempt_fields() {
        let j = open();
        seed_pending_proposal(&j, "m4");
        let state = AppState::load(&j, None).unwrap();
        let d = detail_lines(state.current());
        assert!(d.contains("kind:       proposal"));
        assert!(d.contains("target:     m4"));
        assert!(d.contains("verdict:    pass"));
        assert!(d.contains("rationale:"));
        assert!(d.contains("clean pass for m4"));
    }
}
