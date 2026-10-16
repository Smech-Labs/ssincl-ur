//! Confirmation gate for system-modifying operations.
//!
//! `/etc/pkg.toml`'s top-level `confirm` key selects a level; a level is a
//! monotone dial where each notch confirms a superset of what the looser one
//! does. The gate runs after the plan is printed and after the `--dry-run`
//! early return, so the operator has already seen exactly what would apply.

use std::io::{IsTerminal, Write};

use serde::Deserialize;

use crate::cmd::{Ctx, Error};

/// How much confirmation a system-modifying operation needs. `Destructive` is
/// the default when `/etc/pkg.toml` is absent or omits the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Never prompt.
    None,
    /// Prompt only when `--force` is in play.
    Dangerous,
    /// Prompt for `--force` and for explicit deletions (`remove`,
    /// `autoremove`). Removals incidental to `install`/`upgrade` do not prompt.
    #[default]
    Destructive,
    /// Prompt for every system-modifying command.
    All,
}

/// The command about to apply. Deletions are classified by the command that
/// drives them: `remove`/`autoremove` are explicit deletions; `install` and
/// `upgrade` may remove packages incidentally (a shed subpkg, a replaced
/// provider) and those are not "destructive" for the `destructive` level --
/// that is the "except when deletions happen naturally during upgrades" carve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Install,
    Upgrade,
    Remove,
    Autoremove,
    Repair,
    /// Composing onto a block device. Not an explicit deletion: the target
    /// is refused unless it is an empty whole disk, so an unforced run has
    /// nothing to destroy and must stay non-interactive -- the installer
    /// invokes it through pkexec with no terminal to answer on. `--force` is
    /// what says the disk is not empty, and that is what raises the prompt.
    Compose,
    /// Converging onto a recorded state, which can remove packages.
    Rollback,
}

impl Level {
    /// Does this level require confirmation for `op`, given whether `--force`
    /// was passed?
    fn requires(self, op: Op, forced: bool) -> bool {
        match self {
            Level::None => false,
            Level::Dangerous => forced,
            Level::Destructive => forced || matches!(op, Op::Remove | Op::Autoremove | Op::Rollback),
            Level::All => true,
        }
    }
}

/// Whether a computed plan actually mutates anything -- a no-op converge never
/// prompts.
pub fn plan_has_changes(plan: &pkg_install::Plan) -> bool {
    !plan.closure.install.is_empty()
        || !plan.closure.remove.is_empty()
        || !plan.closure.upgrade.is_empty()
}

/// Gate an about-to-apply transaction. Returns `Ok(())` to proceed; a decline
/// or an inability to prompt is an error so the process exits non-zero.
///
/// `changes` is whether the plan mutates anything (pass `plan_has_changes`);
/// a no-op is waved through. `--yes` and `confirm = "none"` also wave through.
/// When a prompt is required but impossible (no TTY, or `--json`), the caller
/// is told to pass `--yes` rather than left hanging on a read that never
/// returns.
pub fn gate(ctx: &Ctx, op: Op, forced: bool, changes: bool) -> Result<(), Error> {
    if !changes || ctx.assume_yes || !ctx.confirm.requires(op, forced) {
        return Ok(());
    }
    ask(
        ctx,
        "Proceed? [y/N]",
        "confirmation required by the confirm setting in /etc/pkg.toml; \
         re-run with --yes to proceed non-interactively",
    )
}

/// Put a yes/no question to the operator, unconditionally -- no `confirm`
/// level and no `--yes` consulted. Callers that should honour those check
/// them first; callers whose question cannot be delegated to a config dial
/// (pinning a trust anchor) call this directly.
///
/// `hint` is what to tell a caller that cannot be asked (no TTY, or `--json`):
/// it must name the flag that makes the operation non-interactive, since the
/// alternative is hanging on a read that never returns.
pub fn ask(ctx: &Ctx, question: &str, hint: &str) -> Result<(), Error> {
    if ctx.json || !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(Error::Confirm(hint.to_string()));
    }
    crate::common::progress::clear();
    eprint!("{question} ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    let read = std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| Error::Confirm(e.to_string()))?;
    let ans = line.trim();
    if read != 0 && (ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes")) {
        Ok(())
    } else {
        Err(Error::Aborted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn none_never_confirms() {
        for op in [
            Op::Install,
            Op::Upgrade,
            Op::Remove,
            Op::Autoremove,
            Op::Repair,
            Op::Compose,
            Op::Rollback,
        ] {
            assert!(!Level::None.requires(op, false));
            assert!(!Level::None.requires(op, true));
        }
    }

    #[test]
    fn dangerous_only_on_force() {
        assert!(!Level::Dangerous.requires(Op::Remove, false));
        assert!(!Level::Dangerous.requires(Op::Install, false));
        assert!(Level::Dangerous.requires(Op::Install, true));
        assert!(Level::Dangerous.requires(Op::Remove, true));
    }

    #[test]
    fn destructive_confirms_deletions_and_force_not_incidental() {
        // Explicit deletions prompt, forced or not.
        assert!(Level::Destructive.requires(Op::Remove, false));
        assert!(Level::Destructive.requires(Op::Rollback, false));
        assert!(Level::Destructive.requires(Op::Autoremove, false));
        // Install/upgrade removals are incidental -- no prompt unless forced.
        assert!(!Level::Destructive.requires(Op::Install, false));
        assert!(!Level::Destructive.requires(Op::Upgrade, false));
        assert!(!Level::Destructive.requires(Op::Repair, false));
        // A device target that passed the refusal rules is an empty disk;
        // prompting would only strand the installer, which has no terminal.
        assert!(!Level::Destructive.requires(Op::Compose, false));
        assert!(Level::Destructive.requires(Op::Compose, true));
        // --force always prompts at this level.
        assert!(Level::Destructive.requires(Op::Install, true));
        assert!(Level::Destructive.requires(Op::Upgrade, true));
    }

    #[test]
    fn all_confirms_everything() {
        for op in [
            Op::Install,
            Op::Upgrade,
            Op::Remove,
            Op::Autoremove,
            Op::Repair,
            Op::Compose,
            Op::Rollback,
        ] {
            assert!(Level::All.requires(op, false));
            assert!(Level::All.requires(op, true));
        }
    }

    #[test]
    fn levels_nest_monotonically() {
        // Each level requires confirmation for a superset of the looser one.
        let levels = [Level::None, Level::Dangerous, Level::Destructive, Level::All];
        for op in [Op::Install, Op::Upgrade, Op::Remove, Op::Autoremove, Op::Repair] {
            for forced in [false, true] {
                for w in levels.windows(2) {
                    let (looser, tighter) = (w[0], w[1]);
                    if looser.requires(op, forced) {
                        assert!(
                            tighter.requires(op, forced),
                            "{tighter:?} must confirm whatever {looser:?} does ({op:?}, forced={forced})"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn default_is_destructive() {
        assert_eq!(Level::default(), Level::Destructive);
    }
}
