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
use std::path::PathBuf;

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

use crate::dispatcher::DispatcherClient;
use crate::error::Error;
use crate::flow::{AcceptOutcome, apply_accept};
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::model::{CurationMatchType, CurationRuleKind, ProposalState, SuggestionState};
use crate::config::RegistrySet;
use crate::promote::{PromoteOutcome, RebuildRequest, promote_proposal, resolve_registry_for_proposal};
use crate::rows::{Attempt, NewCurationRule, Proposal, SeedSuggestion, Target};
use crate::wake;
use autobuilder_api::BuildMode;

/// `decided_by` attribution recorded against every TUI-driven
/// accept/reject. Stable so journal_query can pivot on it.
pub const DECIDED_BY: &str = "tui";

/// Name what dropping an option did to the rest of the closure, for
/// the flash line. Withdrawing can take back another curator's
/// acceptance and can leave a promoted dependent stale; a flash that
/// said only "withdrew" would hide both.
fn cascade_suffix(c: &crate::closure::CascadeOutcome) -> String {
    let mut parts = Vec::new();
    if !c.reopened.is_empty() {
        parts.push(format!("reopened {}", c.reopened.join(", ")));
    }
    if !c.reverted.is_empty() {
        parts.push(format!("took back the acceptance of {}", c.reverted.join(", ")));
    }
    if !c.stale_promoted.is_empty() {
        parts.push(format!(
            "promoted {} may now be stale",
            c.stale_promoted.join(", ")
        ));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" -- {}", parts.join("; "))
    }
}

/// Read `<attempt_recipe_path>/recipe.toml` for just the
/// `[recipe].version` and `[recipe].release` fields. Returns
/// `None` for any read or parse failure -- the contents overlay
/// caller falls back to the unfiltered listing in that case,
/// which is the existing behaviour rather than a regression.
fn recipe_version_release(attempt_recipe_path: &str) -> Option<(String, u32)> {
    #[derive(serde::Deserialize)]
    struct RecipeShell {
        recipe: RecipeFields,
    }
    #[derive(serde::Deserialize)]
    struct RecipeFields {
        version: String,
        release: u32,
    }
    let recipe_toml = std::path::PathBuf::from(attempt_recipe_path).join("recipe.toml");
    let bytes = std::fs::read_to_string(&recipe_toml).ok()?;
    let parsed: RecipeShell = toml::from_str(&bytes).ok()?;
    Some((parsed.recipe.version, parsed.recipe.release))
}

/// Top-level entry. Sets up the terminal, runs the event loop,
/// always restores the terminal afterwards (even on error).
///
/// `dirs` is plumbed through so accept-class decisions can drive
/// the full side-effect choreography (recipe mutation + auto-seed
/// + wait-block) via [`crate::flow::apply_accept`]. Pass `None`
/// in unit tests; production callers (the `designer review`
/// subcommand) always pass `Some`.
pub fn run_review(
    journal: &Journal,
    dirs: Option<DataDirs>,
    registry_set: RegistrySet,
    scratch_stage_repo_root: Option<PathBuf>,
    rebuild_dispatcher: Option<RebuildDispatcher>,
    malware_journal_dir: Option<PathBuf>,
) -> Result<(), Error> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let result = event_loop(
        &mut terminal,
        journal,
        dirs,
        registry_set,
        scratch_stage_repo_root,
        rebuild_dispatcher,
        malware_journal_dir,
    );
    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    result
}

/// Bundle the TUI needs to fire post-promotion dispatches: a
/// configured dispatcher client + the scratch stage repo the
/// landing/rebuild builds land into. The *landing* dispatch's
/// target registry is no longer carried here -- it is resolved
/// per-closure at approve time from the promoted proposal's
/// closure `registry` (see [`resolve_registry_for_proposal`]), so
/// a multi-registry instance lands each recipe in its own registry.
#[derive(Clone)]
pub struct RebuildDispatcher {
    pub client: DispatcherClient,
    pub stage_repo: String,
}

/// How often the event loop wakes up when there's no input, to
/// re-read the journal and pick up rows designer has written in
/// the background. Short enough that fresh suggestions appear
/// without a keypress; long enough that we're not hammering
/// sqlite while the operator stares at a row.
const BACKGROUND_REFRESH: std::time::Duration = std::time::Duration::from_secs(2);

fn event_loop<B: Backend>(
    terminal: &mut Terminal<B>,
    journal: &Journal,
    dirs: Option<DataDirs>,
    registry_set: RegistrySet,
    scratch_stage_repo_root: Option<PathBuf>,
    rebuild_dispatcher: Option<RebuildDispatcher>,
    malware_journal_dir: Option<PathBuf>,
) -> Result<(), Error> {
    let mut state = AppState::load_with_dispatcher(
        journal,
        dirs,
        registry_set,
        scratch_stage_repo_root,
        rebuild_dispatcher,
    )?
    .with_malware_journal_dir(malware_journal_dir);
    loop {
        terminal.draw(|f| render(f, &state))?;
        // Background refresh: if no keypress arrives within the
        // poll interval, re-read pending items so designer's loop
        // can surface new work without the operator typing.
        // Skip the refresh while a prompt is open -- refreshing
        // would clamp `selected` and could yank the row out from
        // under the operator's confirmation.
        if !event::poll(BACKGROUND_REFRESH)? {
            if state.prompt.is_none() && matches!(state.view, View::List) {
                state.refresh(journal)?;
            }
            continue;
        }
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

/// Top-level view of the TUI. The list view is the default;
/// `Recipe`, `Log`, and `Contents` are full-screen scrollable
/// read-only overlays opened from a proposal row with `v`, `l`,
/// and `c` respectively, and exited with Esc / q.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    List,
    Recipe {
        title: String,
        /// Body content, already assembled with section
        /// separators. Owned so the AppState doesn't need to
        /// re-read on every render frame.
        content: String,
        /// Top line currently rendered; clamps in the renderer
        /// against the body's line count.
        scroll: u16,
    },
    Log {
        title: String,
        content: String,
        scroll: u16,
    },
    Contents {
        title: String,
        content: String,
        scroll: u16,
    },
}

impl View {
    fn is_overlay(&self) -> bool {
        matches!(
            self,
            View::Recipe { .. } | View::Log { .. } | View::Contents { .. }
        )
    }
}

/// Borrow the content + scroll offset of the active overlay
/// (recipe or log). Returns `None` on `View::List`. Lets the
/// scroll actions stay generic across both overlay variants
/// without duplicating per-variant match arms.
fn overlay_scroll_mut(view: &mut View) -> Option<(&str, &mut u16)> {
    match view {
        View::Recipe { content, scroll, .. }
        | View::Log { content, scroll, .. }
        | View::Contents { content, scroll, .. } => Some((content.as_str(), scroll)),
        View::List => None,
    }
}

/// In-memory model the TUI renders from. Re-loaded from the
/// journal after every committed decision so the selection stays
/// pinned to a real, still-pending row.
pub struct AppState {
    items: Vec<ReviewItem>,
    selected: usize,
    prompt: Option<Prompt>,
    flash: Option<String>,
    view: View,
    /// `Some` in production (the `designer review` binary path);
    /// `None` in unit tests that don't need the full flow.
    dirs: Option<DataDirs>,
    /// Resolved registry map for promote-on-approve. Approve walks
    /// the proposal's closure to its registry (or the default) and
    /// promotes into that registry's canonical root. An empty set
    /// means nothing is configured and approve refuses.
    registry_set: RegistrySet,
    /// Root of the dispatcher's scratch stage repo
    /// (`<scratch_stage_repo_root>/pkgs/<name>/...`). Pressing
    /// `c` on a proposal row walks this tree for the target's
    /// published `pkg-meta` files. `None` makes the contents
    /// overlay show a placeholder.
    scratch_stage_repo_root: Option<PathBuf>,
    /// Optional dispatcher binding used to fire scratch rebuilds
    /// when promoting a target unblocks accepted suggestions.
    /// `None` keeps promote pure-local: the rebuild list is still
    /// computed and visible in the flash line, but nothing is
    /// dispatched.
    rebuild_dispatcher: Option<RebuildDispatcher>,
    /// Malware journal directory for the fourth ingest criterion's
    /// promotion gate. Set by [`run_review`] from config; `None`
    /// skips the gate. A builder rather than a constructor parameter
    /// so the three `load*` signatures (and every test that calls
    /// them) stay as they are.
    malware_journal_dir: Option<PathBuf>,
    /// The accept path's stage-repo walk, held across keypresses. One
    /// approve is one walk of every stage root in the overlay stack --
    /// ~20s and a gigabyte of pkg-meta on a real Common -- and a review
    /// session is a run of approves against repos that do not move
    /// between them. Stamped, so an entry dies the moment they do; see
    /// [`crate::decision::GatePreviewCache`].
    gate_cache: crate::decision::GatePreviewCache,
}

impl AppState {
    pub fn load(journal: &Journal, dirs: Option<DataDirs>) -> Result<Self, Error> {
        Self::load_with(journal, dirs, RegistrySet::default(), None)
    }

    pub fn load_with(
        journal: &Journal,
        dirs: Option<DataDirs>,
        registry_set: RegistrySet,
        scratch_stage_repo_root: Option<PathBuf>,
    ) -> Result<Self, Error> {
        Self::load_with_dispatcher(
            journal,
            dirs,
            registry_set,
            scratch_stage_repo_root,
            None,
        )
    }

    pub fn load_with_dispatcher(
        journal: &Journal,
        dirs: Option<DataDirs>,
        registry_set: RegistrySet,
        scratch_stage_repo_root: Option<PathBuf>,
        rebuild_dispatcher: Option<RebuildDispatcher>,
    ) -> Result<Self, Error> {
        let items = load_items(journal)?;
        Ok(Self {
            items,
            selected: 0,
            prompt: None,
            flash: None,
            view: View::List,
            dirs,
            registry_set,
            scratch_stage_repo_root,
            rebuild_dispatcher,
            malware_journal_dir: None,
            gate_cache: crate::decision::GatePreviewCache::default(),
        })
    }

    /// Point the malware promotion gate at its journal. Resolved by
    /// the caller from config -- never from the environment in here.
    #[must_use]
    pub fn with_malware_journal_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.malware_journal_dir = dir;
        self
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

/// Read the recipe directory of `attempt` and assemble a single
/// scrollable text body. Missing optional files are surfaced as
/// inline placeholders -- the goal is "operator sees what's
/// there", not "the build can read it". Tolerates an empty /
/// missing `recipe_path` because tests and edge-case journal rows
/// can carry that shape.
pub fn build_recipe_view(attempt: &Attempt) -> (String, String) {
    let path = std::path::Path::new(&attempt.recipe_path);
    let title = format!("recipe view -- {}", attempt.recipe_path);
    if attempt.recipe_path.is_empty() {
        return (title, "(attempt has no recipe_path)".into());
    }
    let mut buf = String::new();

    let p = path.join("recipe.toml");
    buf.push_str("=== recipe.toml ===\n");
    match std::fs::read_to_string(&p) {
        Ok(s) => {
            buf.push_str(&s);
            if !s.ends_with('\n') {
                buf.push('\n');
            }
        }
        Err(e) => buf.push_str(&format!("(read failed: {e})\n")),
    }
    buf.push('\n');

    let patches_dir = path.join("patches");
    buf.push_str("=== patches/ ===\n");
    match std::fs::read_dir(&patches_dir) {
        Ok(entries) => {
            let mut names: Vec<String> = entries
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().ok().is_some_and(|t| t.is_file()))
                .filter_map(|e| e.file_name().into_string().ok())
                .collect();
            if names.is_empty() {
                buf.push_str("(no patches)\n");
            } else {
                names.sort();
                for n in names {
                    buf.push_str(&n);
                    buf.push('\n');
                }
            }
        }
        Err(_) => buf.push_str("(no patches/ directory)\n"),
    }

    (title, buf)
}

/// Read the winning attempt's combined stdout+stderr log from
/// `attempt.log_path`. Returns a (title, body) pair the TUI's
/// log view consumes. Missing log_path is the common case for
/// attempts captured before the runner started recording it;
/// surface it as a placeholder rather than aborting.
pub fn build_log_view(attempt: &Attempt) -> (String, String) {
    let title = match attempt.log_path.as_deref() {
        Some(p) => format!("log view -- {p}"),
        None => "log view".into(),
    };
    let body = match &attempt.log_path {
        None => "(attempt has no log_path -- captured before runner started recording \
                 it, or the dispatcher didn't return one)"
            .into(),
        Some(p) => match std::fs::read_to_string(p) {
            Ok(s) if s.is_empty() => "(log file is empty)".into(),
            Ok(s) => s,
            Err(e) => format!("(read failed: {p}: {e})"),
        },
    };
    (title, body)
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
    BeginRecipeView,
    BeginLogView,
    BeginContentsView,
    ExitOverlay,
    ScrollDown(u16),
    ScrollUp(u16),
    ScrollToStart,
    ScrollToEnd,
    AppendChar(char),
    Backspace,
    SelectMatchType(CurationMatchType),
    ConfirmPrompt,
    CancelPrompt,
}

/// Map a keypress to an action given the current state. Pure --
/// no journal access, no terminal state.
pub fn dispatch_key(state: &AppState, key: KeyEvent) -> Action {
    // Overlay views (recipe / log) own their own keymap; the
    // list-view bindings (decision verbs, quit) are inert while
    // an overlay is open.
    if state.view.is_overlay() {
        return match key.code {
            KeyCode::Esc | KeyCode::Char('q') => Action::ExitOverlay,
            KeyCode::Char('j') | KeyCode::Down => Action::ScrollDown(1),
            KeyCode::Char('k') | KeyCode::Up => Action::ScrollUp(1),
            KeyCode::PageDown | KeyCode::Char(' ') => Action::ScrollDown(20),
            KeyCode::PageUp => Action::ScrollUp(20),
            KeyCode::Home | KeyCode::Char('g') => Action::ScrollToStart,
            KeyCode::End | KeyCode::Char('G') => Action::ScrollToEnd,
            _ => Action::None,
        };
    }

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
        // Open the full-recipe view for the proposal's winning
        // attempt. Suggestion rows have no recipe to view.
        KeyCode::Char('v') if state.current().is_some_and(ReviewItem::is_proposal) => {
            Action::BeginRecipeView
        }
        // Open the worker's combined stdout/stderr log. Proposal-
        // only; the file's at attempt.log_path. Today's log_path
        // only lands on attempts captured after the dispatcher /
        // runner wire-through; older attempts surface a placeholder.
        KeyCode::Char('l') if state.current().is_some_and(ReviewItem::is_proposal) => {
            Action::BeginLogView
        }
        // Open the published-artifact file listing: every pkg-meta
        // under <scratch_stage_repo_root>/pkgs/<target.name>/ is
        // parsed and rendered with mode / size / path[ -> target]
        // per subpackage. Proposal-only; needs the stage repo root
        // to be configured for the listing to find anything.
        KeyCode::Char('c') if state.current().is_some_and(ReviewItem::is_proposal) => {
            Action::BeginContentsView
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
        Action::BeginRecipeView => {
            // Pure mutation: pull the snapshot off the current
            // ReviewItem (which loaded attempt at refresh-time)
            // and synthesize the body. Suggestions have no recipe.
            if let Some(ReviewItem::Proposal(pv)) = state.current() {
                match &pv.attempt {
                    Some(a) => {
                        let (title, content) = build_recipe_view(a);
                        state.view = View::Recipe {
                            title,
                            content,
                            scroll: 0,
                        };
                        state.flash = None;
                    }
                    None => {
                        state.flash = Some(
                            "recipe view: proposal's winning attempt row is missing".into(),
                        );
                    }
                }
            }
        }
        Action::BeginLogView => {
            if let Some(ReviewItem::Proposal(pv)) = state.current() {
                match &pv.attempt {
                    Some(a) => {
                        let (title, content) = build_log_view(a);
                        state.view = View::Log {
                            title,
                            content,
                            scroll: 0,
                        };
                        state.flash = None;
                    }
                    None => {
                        state.flash = Some(
                            "log view: proposal's winning attempt row is missing".into(),
                        );
                    }
                }
            }
        }
        Action::BeginContentsView => {
            // Identifying the target name comes from the loaded
            // ProposalView snapshot (or its target row). The
            // listing function tolerates a missing stage-repo
            // root by emitting a placeholder body.
            if let Some(ReviewItem::Proposal(pv)) = state.current() {
                let target_name = pv
                    .target
                    .as_ref()
                    .map(|t| t.name.clone())
                    .unwrap_or_else(|| pv.proposal.target_id.as_str().to_string());
                // Pin the listing to the proposal's winning attempt's
                // version+release so iterative rebuilds on disk
                // (release=1, 2, 3, ...) don't pollute one proposal's
                // review.
                let filter = pv
                    .attempt
                    .as_ref()
                    .and_then(|a| recipe_version_release(&a.recipe_path));
                // Resolution order:
                //   1. per-job scratch dir
                //      (<scratch_stage_repo_root>/../scratch/<job_id>),
                //      because pending proposals' artifacts live only there
                //      until promotion copies them to the stage repo.
                //   2. the stage repo itself, for already-promoted targets.
                // job_id = basename(attempt.log_path) without the `.log`
                // extension, matching the dispatcher's per-job layout.
                let stage_root = state.scratch_stage_repo_root.as_deref();
                let per_job_root = stage_root.and_then(|stage| {
                    let log_path = pv.attempt.as_ref().and_then(|a| a.log_path.as_deref())?;
                    let job_id = std::path::Path::new(log_path).file_stem()?.to_str()?;
                    Some(stage.parent()?.join("scratch").join(job_id))
                });
                let lookup_root: Option<PathBuf> = per_job_root
                    .filter(|p| p.join("pkgs").join(&target_name).is_dir())
                    .or_else(|| stage_root.map(|p| p.to_path_buf()));
                let (title, content) = match lookup_root {
                    Some(root) => crate::contents::build_contents_view_filtered(
                        &root,
                        &target_name,
                        filter.as_ref().map(|(v, r)| (v.as_str(), *r)),
                    ),
                    None => (
                        format!("contents view -- {target_name}"),
                        "(no scratch_stage_repo_root configured -- set it in \
                         data/designer/config.toml to enable the contents view)"
                            .into(),
                    ),
                };
                state.view = View::Contents {
                    title,
                    content,
                    scroll: 0,
                };
                state.flash = None;
            }
        }
        Action::ExitOverlay => {
            state.view = View::List;
            state.flash = None;
        }
        Action::ScrollDown(n) => {
            if let Some((content, scroll)) = overlay_scroll_mut(&mut state.view) {
                let lines = content.lines().count() as u16;
                let max = lines.saturating_sub(1);
                *scroll = scroll.saturating_add(n).min(max);
            }
        }
        Action::ScrollUp(n) => {
            if let Some((_, scroll)) = overlay_scroll_mut(&mut state.view) {
                *scroll = scroll.saturating_sub(n);
            }
        }
        Action::ScrollToStart => {
            if let Some((_, scroll)) = overlay_scroll_mut(&mut state.view) {
                *scroll = 0;
            }
        }
        Action::ScrollToEnd => {
            if let Some((content, scroll)) = overlay_scroll_mut(&mut state.view) {
                let lines = content.lines().count() as u16;
                *scroll = lines.saturating_sub(1);
            }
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
                        let flash = approve_proposal(
                            journal,
                            &state.registry_set,
                            state.dirs.as_ref(),
                            state.scratch_stage_repo_root.as_deref(),
                            state.rebuild_dispatcher.as_ref(),
                            &pv.proposal.id,
                            &label,
                            note_opt,
                            state.malware_journal_dir.as_deref(),
                            &mut state.gate_cache,
                        );
                        state.flash = Some(flash);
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
                        Ok(p) => {
                            // The withdrawal is only half of it. Without
                            // the drop the closure keeps naming the
                            // withdrawn N-V-R, and a later member builds,
                            // gates and stages against it. Same call the
                            // HTTP and MCP paths make via
                            // decision::decide_proposal.
                            let cascade = crate::decision::drop_option_for_target(
                                journal,
                                state.dirs.as_ref(),
                                &state.registry_set,
                                state.scratch_stage_repo_root.as_deref(),
                                None,
                                &p.target_id,
                            );
                            if let Some(d) = state.dirs.as_ref() {
                                let _ = wake::wake_designer(&d.pid_path);
                            }
                            format!(
                                "withdrew proposal for {label}{}",
                                cascade.as_ref().map(cascade_suffix).unwrap_or_default()
                            )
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

/// Decide on a pending proposal by running the full promotion
/// ceremony: filesystem copy into the canonical tree, registry
/// append, journal decide, target advance to promoted. Refuses to
/// approve when `canonical_recipes_root` is unset -- the previous
/// fallback "bare `decide_proposal(Approved)` write" silently
/// desynced the journal from reality (proposal Approved + target
/// stuck at Proposed + nothing on disk), see the
/// `target_advance_state` invariant in [`crate::reconcile`]. The
/// only safe approve is the all-or-nothing one.
#[allow(clippy::too_many_arguments)]
fn approve_proposal(
    journal: &Journal,
    registry_set: &RegistrySet,
    dirs: Option<&DataDirs>,
    stage_root: Option<&std::path::Path>,
    rebuild_dispatcher: Option<&RebuildDispatcher>,
    proposal_id: &crate::id::ProposalId,
    label: &str,
    note: Option<&str>,
    malware_journal_dir: Option<&std::path::Path>,
    gate_cache: &mut crate::decision::GatePreviewCache,
) -> String {
    if registry_set.is_empty() {
        return "approve failed: canonical_recipes_root not configured in \
             data/designer/config.toml (configure it and reopen the TUI)".to_string();
    }
    let (root, registry_name) =
        match resolve_registry_for_proposal(journal, registry_set, proposal_id) {
            Ok(v) => v,
            Err(e) => return format!("approve failed: {e}"),
        };
    let stage_roots =
        crate::decision::abi_gate_stage_roots(registry_set, &registry_name, stage_root, None);
    // One candidate, but three gates reading three indexes off the same
    // stage-repo walk -- so one walk, not one per gate, and none at all
    // when the last approve's walk still stands.
    gate_cache.revalidate();
    let (rustlib, soname, resolution) = gate_cache.overlays_for(&stage_roots);
    let gate = crate::promote::AbiGate {
        data_dirs: dirs,
        stage_roots: &stage_roots,
        // The TUI passes no topology above, so the stack is the target's own
        // stage root with no floor chain -- structurally, not by a failed
        // fetch, but with the same consequence for an unmet require.
        topology_unavailable: true,
        malware_journal_dir,
        // The TUI holds no layout snapshot, so it cannot resolve the
        // per-repo opt-out and does not guess: the criterion stays on.
        // Approving through dispatch-web (which does resolve it) is the
        // path that honors the flag.
        malware_enabled: true,
        rustlib_overlay: Some(rustlib),
        soname_overlay: Some(soname),
        resolution_index: Some(resolution),
        // One candidate per keypress, so the store-reading gates read the
        // closure store for themselves rather than memoizing a set of one.
        accepted_siblings: None,
        accepted_sibling_sonames: None,
    };
    match promote_proposal(journal, &root, proposal_id, DECIDED_BY, note, gate) {
        Ok(outcome) if outcome.staged => {
            if let Some(d) = dirs {
                let _ = wake::wake_designer(&d.pid_path);
            }
            // Held: an ABI-cascade dependency, an incomplete plan, or
            // stage mode. Nothing reached canonical, so there is no
            // landing/rebuild dispatch yet. Print the specific reason --
            // only the stage-mode one is waiting on the operator alone.
            format!(
                "{label}: accepted '{}' (staged) -- {}",
                outcome.promoted_name,
                outcome
                    .staged_reason
                    .as_deref()
                    .unwrap_or("nothing written to canonical yet")
            )
        }
        Ok(outcome) => {
            if let Some(d) = dirs {
                let _ = wake::wake_designer(&d.pid_path);
            }
            // Two post-promotion dispatches, both best-effort:
            //   1. Landing: a registry build of the just-promoted
            //      recipe so its signed binary lands in the stage
            //      repo. Without this, downstream consumers cannot
            //      resolve the dep via autobuilder-deps even though
            //      the recipe is in the canonical tree.
            //   2. Rebuild: scratch builds of every recipe that
            //      filed an accepted suggestion naming this dep,
            //      so suggesters are re-verified against the now-
            //      canonical version.
            // A network hiccup on either does not roll back the
            // promotion; the operator can retry with dispatch-cli.
            let landing_summary =
                dispatch_landing(rebuild_dispatcher, &registry_name, &outcome.promoted_name);
            let rebuild_summary =
                dispatch_rebuilds(rebuild_dispatcher, &outcome.rebuild_requests);
            let base = flash_for_promote(label, &outcome, &landing_summary, &rebuild_summary);
            if outcome.also_flushed.is_empty() {
                base
            } else {
                format!(
                    "{base}; ABI cascade also promoted {} (convergence rebuilds them in dep order)",
                    outcome.also_flushed.join(", ")
                )
            }
        }
        Err(e) => format!("promote failed: {e}"),
    }
}

/// Outcome of the post-promotion *landing* dispatch -- the
/// registry build that publishes the just-promoted recipe's
/// signed binary into the stage repo. The flash line surfaces
/// either the submitted run id (success) or the error string
/// (failure) so an operator notices when the binary won't appear
/// in stage-dev. `Skipped(reason)` covers "no dispatcher
/// configured" and "no canonical registry known".
#[derive(Debug, Clone, PartialEq, Eq)]
enum LandingSummary {
    Submitted { run_id: String },
    Failed { error: String },
    Skipped { reason: &'static str },
}

fn dispatch_landing(
    dispatcher: Option<&RebuildDispatcher>,
    registry: &str,
    promoted_name: &str,
) -> LandingSummary {
    let Some(d) = dispatcher else {
        return LandingSummary::Skipped { reason: "no dispatcher configured" };
    };
    match d.client.submit_registry(
        registry,
        Some(promoted_name),
        Some(&d.stage_repo),
        BuildMode::Release,
    ) {
        Ok(run) => LandingSummary::Submitted {
            run_id: run.id.as_str().to_string(),
        },
        Err(e) => LandingSummary::Failed { error: e.to_string() },
    }
}

/// Per-suggester outcome of trying to submit a rebuild scratch
/// build. The flash line in the TUI surfaces these so an operator
/// can see both the submitted run ids and any submission errors
/// (network / token / missing recipe dir) without leaving the
/// view.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RebuildSummary {
    submitted: Vec<(String, String)>, // (suggester_name, run_id)
    failed: Vec<(String, String)>,    // (suggester_name, error)
    /// True when a rebuild request was present but no dispatcher
    /// is configured. Lets the flash differentiate "nothing to
    /// rebuild" from "couldn't rebuild because no dispatcher".
    skipped_no_dispatcher: usize,
}

fn dispatch_rebuilds(
    dispatcher: Option<&RebuildDispatcher>,
    requests: &[RebuildRequest],
) -> RebuildSummary {
    let mut summary = RebuildSummary {
        submitted: Vec::new(),
        failed: Vec::new(),
        skipped_no_dispatcher: 0,
    };
    if requests.is_empty() {
        return summary;
    }
    let Some(d) = dispatcher else {
        summary.skipped_no_dispatcher = requests.len();
        return summary;
    };
    for rr in requests {
        match d.client.submit_scratch(
            &rr.suggester_recipe_path,
            &d.stage_repo,
            None,
            BuildMode::Release,
            // Suggester re-dispatch: attestations ride the autonomous
            // runner path; wiring this path is a follow-up. See
            // docs/design/upstream-signature-attestation.md.
            Vec::new(),
        ) {
            Ok(run) => summary
                .submitted
                .push((rr.suggester_name.clone(), run.id.as_str().to_string())),
            Err(e) => summary.failed.push((rr.suggester_name.clone(), e.to_string())),
        }
    }
    summary
}

fn flash_for_promote(
    label: &str,
    outcome: &PromoteOutcome,
    landing: &LandingSummary,
    rebuilds: &RebuildSummary,
) -> String {
    let mut bits = vec![format!("approved + promoted {label}")];
    bits.push(format!("{} files -> {}", outcome.files_copied, outcome.dest_dir.display()));
    if outcome.registry_updated {
        bits.push("registry.toml updated".into());
    }
    match landing {
        LandingSummary::Submitted { run_id } => {
            bits.push(format!("landing build dispatched (run {run_id})"));
        }
        LandingSummary::Failed { error } => {
            bits.push(format!("landing build FAILED to dispatch: {error}"));
        }
        LandingSummary::Skipped { reason } => {
            bits.push(format!("landing build skipped: {reason}"));
        }
    }
    if !rebuilds.submitted.is_empty() {
        let names: Vec<String> = rebuilds
            .submitted
            .iter()
            .map(|(n, run)| format!("{n} ({run})"))
            .collect();
        bits.push(format!("rebuilds dispatched: {}", names.join(", ")));
    }
    if !rebuilds.failed.is_empty() {
        let names: Vec<String> = rebuilds
            .failed
            .iter()
            .map(|(n, e)| format!("{n} [{e}]"))
            .collect();
        bits.push(format!("rebuilds failed: {}", names.join(", ")));
    }
    if rebuilds.skipped_no_dispatcher > 0 {
        bits.push(format!(
            "{} rebuild(s) skipped (no dispatcher configured)",
            rebuilds.skipped_no_dispatcher
        ));
    }
    bits.join("; ")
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

    let header_text = header_text(state);
    f.render_widget(Paragraph::new(header_text), chunks[0]);

    if let Some((content, scroll, kind)) = overlay_render_payload(&state.view) {
        f.render_widget(
            Paragraph::new(content)
                .scroll((scroll, 0))
                .block(Block::default().borders(Borders::ALL).title(format!(
                    "{kind} view  (j/k scroll  PgUp/PgDn page  g/G start/end  Esc back)",
                ))),
            chunks[1],
        );
        f.render_widget(Paragraph::new(footer_text(state)), chunks[2]);
        return;
    }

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

fn header_text(state: &AppState) -> String {
    match &state.view {
        View::Recipe { title, .. }
        | View::Log { title, .. }
        | View::Contents { title, .. } => title.clone(),
        View::List => format!(
            "designer review -- {} pending ({} sug / {} prop)",
            state.items.len(),
            state.suggestion_count(),
            state.proposal_count(),
        ),
    }
}

/// Return the (content, scroll, kind-label) tuple for the
/// active overlay so the renderer can draw it without caring
/// which variant it is. Kind labels appear in the surrounding
/// box's title line.
fn overlay_render_payload(view: &View) -> Option<(&str, u16, &'static str)> {
    match view {
        View::Recipe { content, scroll, .. } => Some((content.as_str(), *scroll, "recipe")),
        View::Log { content, scroll, .. } => Some((content.as_str(), *scroll, "log")),
        View::Contents { content, scroll, .. } => {
            Some((content.as_str(), *scroll, "contents"))
        }
        View::List => None,
    }
}

fn footer_text(state: &AppState) -> String {
    if let Some(p) = &state.prompt {
        return prompt_footer(p);
    }
    let hints = hints_for(state);
    match &state.flash {
        Some(flash) => format!("[{flash}]  {hints}"),
        None => hints,
    }
}

/// Build the footer hint string. The action verbs adapt to the
/// current row's kind so operators see only the bindings that
/// actually fire.
fn hints_for(state: &AppState) -> String {
    if state.view.is_overlay() {
        return "j/k scroll  PgUp/PgDn page  g/G start/end  Esc back  q back".into();
    }
    match state.current() {
        None => "j/k move  q quit".into(),
        Some(ReviewItem::Suggestion(_)) => {
            "j/k move  a accept  r reject  d deny-rule  q quit".into()
        }
        Some(ReviewItem::Proposal(_)) => {
            "j/k move  a approve  r reject  w withdraw  v recipe  l log  c contents  q quit"
                .into()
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
            derived_from_rule_id: None,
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
    fn refresh_preserves_prompt_and_view() {
        // The background-refresh tick re-runs `state.refresh()`
        // periodically. Prompt and view must survive so a refresh
        // never yanks the operator out of an in-flight decision
        // or the recipe view.
        let j = open();
        add_pending(&j, "a");
        let mut state = AppState::load(&j, None).unwrap();
        state.prompt = Some(Prompt::Accept { note: "wip".into() });
        state.view = View::List;
        state.refresh(&j).unwrap();
        assert_eq!(state.prompt, Some(Prompt::Accept { note: "wip".into() }));
        assert!(matches!(state.view, View::List));

        state.prompt = None;
        state.view = View::Recipe {
            title: "t".into(),
            content: "x\ny\n".into(),
            scroll: 1,
        };
        state.refresh(&j).unwrap();
        match &state.view {
            View::Recipe { title, content, scroll } => {
                assert_eq!(title, "t");
                assert_eq!(content, "x\ny\n");
                assert_eq!(*scroll, 1);
            }
            other => panic!("refresh evicted the recipe view: {other:?}"),
        }
    }

    #[test]
    fn refresh_picks_up_newly_inserted_pending_rows() {
        // A new suggestion landing while the TUI is open should
        // appear on the next refresh tick without operator input.
        let j = open();
        add_pending(&j, "readline");
        let mut state = AppState::load(&j, None).unwrap();
        assert_eq!(state.items.len(), 1);
        // Designer writes a new suggestion out-of-band.
        add_pending(&j, "ncurses");
        // Operator hasn't pressed anything; simulate a background
        // refresh tick.
        state.refresh(&j).unwrap();
        assert_eq!(state.items.len(), 2);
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
                "[recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n\
                 [[source]]\nname = \"main\"\nurl = \"https://example.com/{name}.tar.gz\"\nsha256 = \"{}\"\n\n\
                 [build_deps]\nneeded = []\n",
                "a".repeat(64),
            ),
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("patches")).unwrap();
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
            derived_from_rule_id: None,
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
                derived_from_rule_id: None,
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
    fn confirm_accept_on_proposal_with_canonical_root_promotes_to_filesystem() {
        // With canonical_recipes_root configured, TUI approve runs
        // the full promotion ceremony: copy candidate -> canonical,
        // update registry, mark proposal Approved, target Promoted.
        let j = open();
        let tmp = tempfile::tempdir().unwrap();
        // Build a candidate the proposal can point at.
        let candidate = tmp.path().join("candidates/hello/01ZZZ");
        std::fs::create_dir_all(&candidate).unwrap();
        std::fs::write(
            candidate.join("recipe.toml"),
            "[recipe]\nname = \"hello\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n",
        )
        .unwrap();

        // Canonical tree the operator promotes into.
        let canon = tmp.path().join("recipes/dev");
        std::fs::create_dir_all(canon.join("recipes")).unwrap();
        std::fs::write(canon.join("registry.toml"), "[registry]\nname = \"dev\"\n").unwrap();

        // Seed a closure/target/attempt/proposal -- mirrors what
        // designer's runner builds during a successful build.
        use crate::rows::{NewAttempt, NewClosure, NewProposal, NewTarget};
        let c = j
            .insert_closure(&NewClosure {
                name: "stage1".into(),
                spec_path: "/tmp/s.toml".into(),
            })
            .unwrap();
        let t = j
            .insert_target(&NewTarget {
                closure_id: c,
                name: "hello".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some(candidate.to_str().unwrap().into()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: candidate.to_str().unwrap().into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None)
            .unwrap();
        let pid = j
            .propose_promotion(&NewProposal {
                target_id: t.clone(),
                winning_attempt_id: a,
                rationale: "ok".into(),
            })
            .unwrap();
        // Satisfy the license scan gate (sourceless candidate -> "").
        j.insert_license_scan(&crate::rows::NewLicenseScan {
            recipe_name: "hello".into(),
            source_sha256s: String::new(),
            scan_id: "01KTDMPGCJ4BF90K8G4N2EREM7".into(),
            aggregate: "MIT".into(),
            unknown_unresolved: 0,
            attached_by: "test".into(),
            note: None,
            status: crate::model::LicenseScanStatus::Attached,
            review_reason: None,
        })
        .unwrap();

        let mut state =
            AppState::load_with(&j, None, RegistrySet::single("dev", canon.clone()), None).unwrap();
        apply_action(&mut state, Action::BeginAccept, &j).unwrap();
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();

        // Journal: proposal approved, target promoted.
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Approved
        );
        assert_eq!(
            j.get_target(&t).unwrap().unwrap().state,
            crate::model::TargetState::Promoted
        );
        // Filesystem: canonical tree now has the recipe.
        assert!(canon.join("recipes/hello/recipe.toml").is_file());
        let reg = std::fs::read_to_string(canon.join("registry.toml")).unwrap();
        assert!(reg.contains("path = \"recipes/hello\""));
        // Flash mentions the side effects.
        let flash = state.flash.as_deref().unwrap();
        assert!(flash.contains("approved + promoted hello"), "{flash}");
        assert!(flash.contains("files ->"), "{flash}");
        assert!(flash.contains("registry.toml updated"), "{flash}");
    }

    #[test]
    fn confirm_accept_without_canonical_root_refuses_and_changes_nothing() {
        // No canonical_recipes_root configured -> the TUI refuses
        // to approve. The journal must stay untouched (the prior
        // bare-fallback that wrote `ProposalState::Approved`
        // without advancing the target produced the m4-style
        // drift that motivated the reconcile pass).
        let j = open();
        let (pid, tid) = seed_pending_proposal(&j, "m4");
        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::BeginAccept, &j).unwrap();
        for c in "lgtm".chars() {
            apply_action(&mut state, Action::AppendChar(c), &j).unwrap();
        }
        apply_action(&mut state, Action::ConfirmPrompt, &j).unwrap();

        // Proposal stays Pending; the journal write never happened.
        let got = j.get_proposal(&pid).unwrap().unwrap();
        assert_eq!(got.state, ProposalState::Pending);
        assert!(got.decided_at.is_none());
        assert!(got.decided_by.is_none());
        // Target stays Pending too (never advanced).
        let t = j.get_target(&tid).unwrap().unwrap();
        assert_eq!(t.state, crate::model::TargetState::Pending);
        // Flash surfaces the configure-this-first error.
        let flash = state.flash.as_deref().unwrap();
        assert!(
            flash.contains("canonical_recipes_root not configured"),
            "{flash}"
        );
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
    fn build_recipe_view_dumps_recipe_and_patches() {
        use crate::id::AttemptId;
        let tmp = tempfile::tempdir().unwrap();
        let dir = write_minimal_recipe(tmp.path(), "m4");
        // Sprinkle a patch into patches/ to prove it shows up.
        std::fs::write(dir.join("patches/fix-glibc.patch"), "diff").unwrap();

        let a = Attempt {
            id: AttemptId::from("x"),
            target_id: crate::id::TargetId::from("t"),
            parent_id: None,
            recipe_path: dir.to_str().unwrap().into(),
            mutation: "{}".into(),
            rule_id: None,
            run_id: None,
            job_id: None,
            started_at: None,
            finished_at: None,
            verdict: None,
            error_excerpt: None,
            log_path: None,
            budget_class: None,
            created_at: "".into(),
            recipe_digest: None,
        };
        let (title, body) = build_recipe_view(&a);
        assert!(title.contains("recipe view"));
        assert!(body.contains("=== recipe.toml ==="));
        assert!(body.contains("name = \"m4\""));
        assert!(body.contains("=== patches/ ==="));
        assert!(body.contains("fix-glibc.patch"));
    }

    #[test]
    fn build_recipe_view_tolerates_missing_files() {
        use crate::id::AttemptId;
        let tmp = tempfile::tempdir().unwrap();
        // Empty directory -- no recipe.toml, no patches/.
        let a = Attempt {
            id: AttemptId::from("x"),
            target_id: crate::id::TargetId::from("t"),
            parent_id: None,
            recipe_path: tmp.path().to_str().unwrap().into(),
            mutation: "{}".into(),
            rule_id: None,
            run_id: None,
            job_id: None,
            started_at: None,
            finished_at: None,
            verdict: None,
            error_excerpt: None,
            log_path: None,
            budget_class: None,
            created_at: "".into(),
            recipe_digest: None,
        };
        let (_, body) = build_recipe_view(&a);
        assert!(body.contains("=== recipe.toml ==="));
        assert!(body.contains("(read failed"));
        assert!(body.contains("(no patches/ directory)"));
    }

    #[test]
    fn build_log_view_reads_attempt_log_path() {
        use crate::id::AttemptId;
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("worker.log");
        std::fs::write(&p, "configure: building m4\nmake: ok\n").unwrap();
        let a = Attempt {
            id: AttemptId::from("x"),
            target_id: crate::id::TargetId::from("t"),
            parent_id: None,
            recipe_path: "/tmp/r".into(),
            mutation: "{}".into(),
            rule_id: None,
            run_id: None,
            job_id: None,
            started_at: None,
            finished_at: None,
            verdict: None,
            error_excerpt: None,
            log_path: Some(p.to_str().unwrap().into()),
            budget_class: None,
            created_at: "".into(),
            recipe_digest: None,
        };
        let (title, body) = build_log_view(&a);
        assert!(title.contains("log view"));
        assert!(title.contains("worker.log"));
        assert!(body.contains("configure: building m4"));
        assert!(body.contains("make: ok"));
    }

    #[test]
    fn build_log_view_handles_missing_log_path() {
        use crate::id::AttemptId;
        let a = Attempt {
            id: AttemptId::from("x"),
            target_id: crate::id::TargetId::from("t"),
            parent_id: None,
            recipe_path: "/tmp/r".into(),
            mutation: "{}".into(),
            rule_id: None,
            run_id: None,
            job_id: None,
            started_at: None,
            finished_at: None,
            verdict: None,
            error_excerpt: None,
            log_path: None,
            budget_class: None,
            created_at: "".into(),
            recipe_digest: None,
        };
        let (_, body) = build_log_view(&a);
        assert!(body.contains("attempt has no log_path"), "{body}");
    }

    #[test]
    fn build_log_view_handles_unreadable_file() {
        use crate::id::AttemptId;
        let a = Attempt {
            id: AttemptId::from("x"),
            target_id: crate::id::TargetId::from("t"),
            parent_id: None,
            recipe_path: "/tmp/r".into(),
            mutation: "{}".into(),
            rule_id: None,
            run_id: None,
            job_id: None,
            started_at: None,
            finished_at: None,
            verdict: None,
            error_excerpt: None,
            log_path: Some("/definitely/does/not/exist.log".into()),
            budget_class: None,
            created_at: "".into(),
            recipe_digest: None,
        };
        let (_, body) = build_log_view(&a);
        assert!(body.contains("(read failed"), "{body}");
    }

    #[test]
    fn dispatch_c_on_proposal_opens_contents_view() {
        let j = open();
        seed_pending_proposal(&j, "m4");
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(
            dispatch_key(&state, key(KeyCode::Char('c'))),
            Action::BeginContentsView
        );
    }

    #[test]
    fn dispatch_c_on_suggestion_is_inert() {
        let j = open();
        add_pending(&j, "readline");
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('c'))), Action::None);
    }

    #[test]
    fn contents_view_without_stage_root_shows_placeholder() {
        let j = open();
        seed_pending_proposal(&j, "m4");
        let mut state =
            AppState::load_with(&j, None, RegistrySet::default(), None).unwrap();
        apply_action(&mut state, Action::BeginContentsView, &j).unwrap();
        match &state.view {
            View::Contents { content, .. } => {
                assert!(
                    content.contains("no scratch_stage_repo_root configured"),
                    "got: {content}"
                );
            }
            other => panic!("expected Contents view, got {other:?}"),
        }
    }

    #[test]
    fn contents_view_prefers_per_job_scratch_over_stage_repo() {
        // A pending proposal's artifacts only live in the per-job
        // scratch dir (<scratch_root>/<job_id>/pkgs/...) until
        // promotion copies them into the stage repo. The contents
        // overlay must look there first; otherwise pending tar /
        // patch / etc. show "no pkg-meta found" instead of the
        // build's actual output.
        use crate::rows::{NewAttempt, NewClosure, NewProposal, NewTarget};
        let j = open();
        let c = j
            .insert_closure(&NewClosure {
                name: "stage1".into(),
                spec_path: "/tmp/stage1.toml".into(),
            })
            .unwrap();
        let t = j
            .insert_target(&NewTarget {
                closure_id: c,
                name: "hello".into(),
                upstream: "https://example.com/hello.tar.gz".into(),
                topo_rank: 0,
                recipe_path: Some("/tmp/hello".into()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: "/tmp/hello".into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: Some("default".into()),
            })
            .unwrap();
        let job_id = "01KAB000000000000000000000";
        let log_path = format!("/tmp/logs/{job_id}.log");
        j.attempt_finish(
            &a,
            crate::model::AttemptVerdict::Pass,
            None,
            Some(&log_path),
        )
        .unwrap();
        j.propose_promotion(&NewProposal {
            target_id: t,
            winning_attempt_id: a,
            rationale: "clean pass".into(),
        })
        .unwrap();

        // Lay out the dispatcher's sibling repo dirs:
        //   <root>/repo/stage-dev/      <- stage repo (empty)
        //   <root>/repo/scratch/<job>/  <- per-job artifacts (populated)
        let tmp = tempfile::tempdir().unwrap();
        let stage_root = tmp.path().join("repo/stage-dev");
        std::fs::create_dir_all(&stage_root).unwrap();
        let per_job_meta = tmp
            .path()
            .join("repo/scratch")
            .join(job_id)
            .join("pkgs/hello/bin/1.0.0/1/x86_64");
        std::fs::create_dir_all(&per_job_meta).unwrap();
        std::fs::write(per_job_meta.join("pkg-meta"), MINIMAL_HELLO_META).unwrap();

        let mut state =
            AppState::load_with(&j, None, RegistrySet::default(), Some(stage_root)).unwrap();
        apply_action(&mut state, Action::BeginContentsView, &j).unwrap();
        match &state.view {
            View::Contents { content, .. } => {
                assert!(content.contains("/usr/bin/hello"), "{content}");
                assert!(content.contains("1 subpackage"), "{content}");
            }
            other => panic!("expected Contents view, got {other:?}"),
        }
    }

    #[test]
    fn contents_view_with_stage_root_reads_published_pkg_meta() {
        // End-to-end: seed a proposal for "hello", write a real
        // pkg-meta into a fake stage repo, press `c`, verify the
        // overlay body reflects the file listing.
        let j = open();
        seed_pending_proposal(&j, "hello");
        let tmp = tempfile::tempdir().unwrap();
        let meta_dir = tmp
            .path()
            .join("pkgs/hello/bin/1.0.0/1/x86_64");
        std::fs::create_dir_all(&meta_dir).unwrap();
        std::fs::write(meta_dir.join("pkg-meta"), MINIMAL_HELLO_META).unwrap();

        let mut state = AppState::load_with(
            &j,
            None,
            RegistrySet::default(),
            Some(tmp.path().to_path_buf()),
        )
        .unwrap();
        apply_action(&mut state, Action::BeginContentsView, &j).unwrap();
        match &state.view {
            View::Contents { title, content, .. } => {
                assert!(title.contains("hello"), "{title}");
                assert!(content.contains("[bin "), "{content}");
                assert!(content.contains("/usr/bin/hello"), "{content}");
                assert!(content.contains("1 subpackage"), "{content}");
            }
            other => panic!("expected Contents view, got {other:?}"),
        }
    }

    /// Inline minimal pkg-meta used by the TUI contents test
    /// above. Shape mirrors the per-build manifests in
    /// data/repo/stage-dev/pkgs/<name>/.
    const MINIMAL_HELLO_META: &str = r#"[package]
name    = "hello"
subpkg  = "bin"
version = "1.0.0"
release = 1
arch    = "x86_64"

[payload]
algorithm = "tar.zst"
sha256    = "0000000000000000000000000000000000000000000000000000000000000000"
size      = 2907

[deps.requires]
[deps.provides]
[deps.conflicts]

[multi-installable]
enabled = false

[drops.sysusers]
[drops.tmpfiles]
[drops.preset]

[license]
spdx  = "NOASSERTION"
files = []

[[files]]
type = "directory"
mode = "0755"
path = "/usr/bin"

[[files]]
type = "regular"
mode = "0755"
path = "/usr/bin/hello"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
size = 13768

[signature]
algorithm  = "ed25519"
public_key = "0000000000000000000000000000000000000000000000000000000000000000"
value      = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
"#;

    #[test]
    fn dispatch_l_on_proposal_opens_log_view() {
        let j = open();
        seed_pending_proposal(&j, "m4");
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(
            dispatch_key(&state, key(KeyCode::Char('l'))),
            Action::BeginLogView
        );
    }

    #[test]
    fn dispatch_l_on_suggestion_is_inert() {
        let j = open();
        add_pending(&j, "readline");
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('l'))), Action::None);
    }

    #[test]
    fn log_view_shares_overlay_keymap_with_recipe_view() {
        // Home/End and g/G jumps to start/end work in both
        // overlays; q/Esc exits both.
        let state = AppState {
            items: vec![],
            selected: 0,
            prompt: None,
            flash: None,
            view: View::Log {
                title: "t".into(),
                content: "a\nb\nc\nd\n".into(),
                scroll: 2,
            },
            dirs: None,
            registry_set: RegistrySet::default(),
            scratch_stage_repo_root: None,
            rebuild_dispatcher: None,
            malware_journal_dir: None,
            gate_cache: Default::default(),
        };
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('q'))), Action::ExitOverlay);
        assert_eq!(dispatch_key(&state, key(KeyCode::Esc)), Action::ExitOverlay);
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('j'))), Action::ScrollDown(1));
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('k'))), Action::ScrollUp(1));
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('g'))), Action::ScrollToStart);
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('G'))), Action::ScrollToEnd);
        assert_eq!(dispatch_key(&state, key(KeyCode::Home)), Action::ScrollToStart);
        assert_eq!(dispatch_key(&state, key(KeyCode::End)), Action::ScrollToEnd);
        // Decision verbs inert in overlay.
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('a'))), Action::None);
    }

    #[test]
    fn scroll_to_start_and_end_clamp_correctly() {
        let mut state = AppState {
            items: vec![],
            selected: 0,
            prompt: None,
            flash: None,
            view: View::Log {
                title: "t".into(),
                content: "a\nb\nc\nd\n".into(), // 5 lines (incl. trailing "")
                scroll: 2,
            },
            dirs: None,
            registry_set: RegistrySet::default(),
            scratch_stage_repo_root: None,
            rebuild_dispatcher: None,
            malware_journal_dir: None,
            gate_cache: Default::default(),
        };
        let j = open();
        apply_action(&mut state, Action::ScrollToStart, &j).unwrap();
        if let View::Log { scroll, .. } = &state.view {
            assert_eq!(*scroll, 0);
        } else {
            panic!("expected Log");
        }
        apply_action(&mut state, Action::ScrollToEnd, &j).unwrap();
        if let View::Log { scroll, .. } = &state.view {
            // 4 newlines means content.lines().count() == 4; max == 3.
            assert_eq!(*scroll, 3);
        } else {
            panic!("expected Log");
        }
    }

    #[test]
    fn dispatch_v_on_proposal_opens_recipe_view() {
        let j = open();
        seed_pending_proposal(&j, "m4");
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(
            dispatch_key(&state, key(KeyCode::Char('v'))),
            Action::BeginRecipeView
        );
    }

    #[test]
    fn dispatch_v_on_suggestion_is_inert() {
        let j = open();
        add_pending(&j, "readline");
        let state = AppState::load(&j, None).unwrap();
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('v'))), Action::None);
    }

    #[test]
    fn recipe_view_keymap_owns_input() {
        // While the recipe view is open the list-view bindings
        // must not fire: q exits the view (does not quit the app),
        // a/r/d/w are inert, j/k scrolls.
        let mut state = AppState {
            items: vec![],
            selected: 0,
            prompt: None,
            flash: None,
            view: View::Recipe {
                title: "t".into(),
                content: "line1\nline2\nline3\n".into(),
                scroll: 0,
            },
            dirs: None,
            registry_set: RegistrySet::default(),
            scratch_stage_repo_root: None,
            rebuild_dispatcher: None,
            malware_journal_dir: None,
            gate_cache: Default::default(),
        };
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('q'))), Action::ExitOverlay);
        assert_eq!(dispatch_key(&state, key(KeyCode::Esc)), Action::ExitOverlay);
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('j'))), Action::ScrollDown(1));
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('k'))), Action::ScrollUp(1));
        assert_eq!(dispatch_key(&state, key(KeyCode::PageDown)), Action::ScrollDown(20));
        assert_eq!(dispatch_key(&state, key(KeyCode::PageUp)), Action::ScrollUp(20));
        // Decision verbs inert.
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('a'))), Action::None);
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('r'))), Action::None);
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('d'))), Action::None);
        assert_eq!(dispatch_key(&state, key(KeyCode::Char('w'))), Action::None);
        // Touch state to silence the unused-mut lint via use of the field.
        state.flash = None;
    }

    #[test]
    fn scroll_actions_clamp_at_zero_and_end() {
        let mut state = AppState {
            items: vec![],
            selected: 0,
            prompt: None,
            flash: None,
            view: View::Recipe {
                title: "t".into(),
                content: "a\nb\nc\n".into(),
                scroll: 0,
            },
            dirs: None,
            registry_set: RegistrySet::default(),
            scratch_stage_repo_root: None,
            rebuild_dispatcher: None,
            malware_journal_dir: None,
            gate_cache: Default::default(),
        };
        // Sqlite-less journal -- apply_action only touches state.
        let j = open();

        // Up at zero stays zero.
        apply_action(&mut state, Action::ScrollUp(5), &j).unwrap();
        if let View::Recipe { scroll, .. } = &state.view {
            assert_eq!(*scroll, 0);
        } else {
            panic!("recipe view evicted");
        }

        // Down past end clamps to (lines - 1).
        apply_action(&mut state, Action::ScrollDown(100), &j).unwrap();
        if let View::Recipe { scroll, .. } = &state.view {
            // 4 lines of content (a, b, c, "") -- max == 3.
            assert!(*scroll <= 3, "scroll = {scroll}");
            assert!(*scroll >= 2, "scroll = {scroll}");
        } else {
            panic!("recipe view evicted");
        }
    }

    #[test]
    fn begin_recipe_view_reads_files_and_exit_returns_to_list() {
        use crate::rows::{NewAttempt, NewClosure, NewProposal, NewTarget};
        let j = open();
        let tmp = tempfile::tempdir().unwrap();
        let dir = write_minimal_recipe(tmp.path(), "m4");

        let c = j.insert_closure(&NewClosure {
            name: "s1".into(),
            spec_path: "/tmp/s1.toml".into(),
        }).unwrap();
        let t = j.insert_target(&NewTarget {
            closure_id: c,
            name: "m4".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: Some(dir.to_str().unwrap().into()),
        }).unwrap();
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: dir.to_str().unwrap().into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None).unwrap();
        j.propose_promotion(&NewProposal {
            target_id: t,
            winning_attempt_id: a,
            rationale: "ok".into(),
        }).unwrap();

        let mut state = AppState::load(&j, None).unwrap();
        apply_action(&mut state, Action::BeginRecipeView, &j).unwrap();
        match &state.view {
            View::Recipe { content, title, .. } => {
                assert!(title.contains("recipe view"));
                assert!(content.contains("=== recipe.toml ==="));
                assert!(content.contains("name = \"m4\""));
            }
            other => panic!("expected recipe view, got {other:?}"),
        }
        // Header reflects the view.
        let h = header_text(&state);
        assert!(h.contains("recipe view"), "header was {h}");

        apply_action(&mut state, Action::ExitOverlay, &j).unwrap();
        assert!(matches!(state.view, View::List));
        let h = header_text(&state);
        assert!(h.contains("designer review"));
    }

    #[test]
    fn footer_in_recipe_view_shows_scroll_hints() {
        let state = AppState {
            items: vec![],
            selected: 0,
            prompt: None,
            flash: None,
            view: View::Recipe {
                title: "t".into(),
                content: "x".into(),
                scroll: 0,
            },
            dirs: None,
            registry_set: RegistrySet::default(),
            scratch_stage_repo_root: None,
            rebuild_dispatcher: None,
            malware_journal_dir: None,
            gate_cache: Default::default(),
        };
        let f = footer_text(&state);
        assert!(f.contains("scroll"));
        assert!(f.contains("Esc back"));
        // No list-view verbs leak into the footer.
        assert!(!f.contains("approve"));
        assert!(!f.contains("deny-rule"));
    }

    #[test]
    fn footer_on_proposal_row_shows_overlay_hints() {
        let j = open();
        seed_pending_proposal(&j, "m4");
        let state = AppState::load(&j, None).unwrap();
        let f = footer_text(&state);
        assert!(f.contains("v recipe"), "footer was: {f}");
        assert!(f.contains("l log"), "footer was: {f}");
        assert!(f.contains("c contents"), "footer was: {f}");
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

    // ---- rebuild dispatch on promotion ----

    fn one_request(name: &str) -> RebuildRequest {
        RebuildRequest {
            suggester_target_id: crate::id::TargetId::from("01TGT"),
            suggester_name: name.into(),
            suggester_recipe_path: PathBuf::from("/abs/recipe"),
            reason: format!("test-fixture rebuild for {name}"),
        }
    }

    #[test]
    fn dispatch_rebuilds_with_empty_requests_returns_empty_summary() {
        let s = dispatch_rebuilds(None, &[]);
        assert!(s.submitted.is_empty());
        assert!(s.failed.is_empty());
        assert_eq!(s.skipped_no_dispatcher, 0);
    }

    #[test]
    fn dispatch_rebuilds_without_dispatcher_marks_skipped() {
        let s = dispatch_rebuilds(None, &[one_request("bash"), one_request("zsh")]);
        assert!(s.submitted.is_empty());
        assert!(s.failed.is_empty());
        assert_eq!(s.skipped_no_dispatcher, 2);
    }

    #[test]
    fn dispatch_landing_without_dispatcher_skips_with_reason() {
        match dispatch_landing(None, "dev", "mpfr") {
            LandingSummary::Skipped { reason } => {
                assert!(reason.contains("no dispatcher"), "got: {reason}");
            }
            other => panic!("expected Skipped, got {other:?}"),
        }
    }

    #[test]
    fn flash_for_promote_reports_landing_submitted_run_id() {
        let outcome = promote_outcome_fixture(vec![]);
        let summary = RebuildSummary {
            submitted: vec![],
            failed: vec![],
            skipped_no_dispatcher: 0,
        };
        let landing = LandingSummary::Submitted {
            run_id: "01ABCDEF".into(),
        };
        let line = flash_for_promote("readline", &outcome, &landing, &summary);
        assert!(
            line.contains("landing build dispatched (run 01ABCDEF)"),
            "got: {line}"
        );
    }

    #[test]
    fn flash_for_promote_reports_landing_submission_failure() {
        let outcome = promote_outcome_fixture(vec![]);
        let summary = RebuildSummary {
            submitted: vec![],
            failed: vec![],
            skipped_no_dispatcher: 0,
        };
        let landing = LandingSummary::Failed {
            error: "socket connect refused".into(),
        };
        let line = flash_for_promote("readline", &outcome, &landing, &summary);
        assert!(
            line.contains("landing build FAILED to dispatch: socket connect refused"),
            "got: {line}"
        );
    }

    #[test]
    fn flash_for_promote_reports_landing_skipped_reason() {
        let outcome = promote_outcome_fixture(vec![]);
        let summary = RebuildSummary {
            submitted: vec![],
            failed: vec![],
            skipped_no_dispatcher: 0,
        };
        let landing = LandingSummary::Skipped {
            reason: "canonical registry name not configured",
        };
        let line = flash_for_promote("readline", &outcome, &landing, &summary);
        assert!(
            line.contains(
                "landing build skipped: canonical registry name not configured"
            ),
            "got: {line}"
        );
    }

    fn promote_outcome_fixture(rebuilds: Vec<RebuildRequest>) -> PromoteOutcome {
        PromoteOutcome {
            promoted_name: "readline".into(),
            dest_dir: PathBuf::from("/abs/recipes/readline"),
            files_copied: 3,
            registry_updated: true,
            proposal_approved: true,
            target_promoted: true,
            rebuild_requests: rebuilds,
            staged: false,
            staged_reason: None,
            also_flushed: Vec::new(),
        }
    }

    #[test]
    fn flash_for_promote_lists_dispatched_rebuilds() {
        let outcome = promote_outcome_fixture(vec![]);
        let summary = RebuildSummary {
            submitted: vec![("bash".into(), "01RUN".into())],
            failed: vec![],
            skipped_no_dispatcher: 0,
        };
        let landing = LandingSummary::Submitted { run_id: "01LAND".into() };
        let line = flash_for_promote("readline", &outcome, &landing, &summary);
        assert!(line.contains("approved + promoted readline"));
        assert!(line.contains("rebuilds dispatched: bash (01RUN)"), "got: {line}");
        assert!(!line.contains("rebuilds failed"));
        // No rebuild was skipped. (Landing is its own line, asserted in
        // the dedicated landing tests.)
        assert!(!line.contains("rebuild(s) skipped"), "got: {line}");
    }

    #[test]
    fn flash_for_promote_reports_failed_submissions() {
        let outcome = promote_outcome_fixture(vec![]);
        let summary = RebuildSummary {
            submitted: vec![],
            failed: vec![("bash".into(), "connection refused".into())],
            skipped_no_dispatcher: 0,
        };
        let landing = LandingSummary::Skipped { reason: "test" };
        let line = flash_for_promote("readline", &outcome, &landing, &summary);
        assert!(line.contains("rebuilds failed: bash [connection refused]"), "got: {line}");
    }

    #[test]
    fn flash_for_promote_notes_skipped_when_no_dispatcher() {
        let outcome = promote_outcome_fixture(vec![]);
        let summary = RebuildSummary {
            submitted: vec![],
            failed: vec![],
            skipped_no_dispatcher: 2,
        };
        let landing = LandingSummary::Skipped { reason: "test" };
        let line = flash_for_promote("readline", &outcome, &landing, &summary);
        assert!(
            line.contains("2 rebuild(s) skipped (no dispatcher configured)"),
            "got: {line}"
        );
    }

    #[test]
    fn flash_for_promote_omits_rebuild_lines_when_nothing_to_say() {
        let outcome = promote_outcome_fixture(vec![]);
        let summary = RebuildSummary {
            submitted: vec![],
            failed: vec![],
            skipped_no_dispatcher: 0,
        };
        let landing = LandingSummary::Skipped { reason: "test" };
        let line = flash_for_promote("readline", &outcome, &landing, &summary);
        assert!(!line.contains("rebuild"), "got: {line}");
    }
}
