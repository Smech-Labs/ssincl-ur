# The promotion commit

A canonical recipe registry is a git working tree, and a promotion into
it is a commit. This document is the contract that commit keeps: what a
reader may rely on, and what a writer must produce.

The mechanism -- when a promotion commits, in what order, and what
happens when it fails -- is in
[`../components/designer.md`](../components/designer.md) under
"Promotion commits". The implementing crate is
[`registry-git`](../components/registry-git.md).

## Why the commit exists

The journal already knows who approved a recipe, why it was proposed,
and which build produced the bytes. The registry's history knew none of
it: promotion copied a directory in and stopped, and the commit was a
separate manual act that could describe the change any way it liked, or
be forgotten.

Attaching the commit to the approval closes that gap at the only moment
the facts are all in hand. It also gives the tree a second, independent
record of a decision the journal holds -- which is what makes a crash
between the two recoverable rather than ambiguous.

## What is committed

Exactly the paths the promotion wrote: `recipes/<name>` for each
member, plus `registry.toml` when an entry was added. Never more.

This is the load-bearing property. A registry checkout carries the
operator's own work -- modified recipes, whole untracked directories --
and a promotion that swept those in would publish content nobody
approved, under an approver's name. So the commit is built through a
private index rather than the repository's own, and the promotion
refuses outright if the paths it is about to write are already dirty
(see [Refusals](#refusals)).

Empty directories are absent, because git cannot record one.
`recipes/*/patches` is empty in shipped recipes; that divergence
between tree and commit is inert and is not an error.

## Message grammar

```
<subject>

<optional prose, one blank line after the subject>

<trailer block, one blank line before it>
```

Subject is `<recipe>: <version>-<release>` for a single promotion. A
batch names the set instead: `flush <N> members of plan <plan-id>`, or
the closure when there is no plan.

Trailers are `Key: value`, one per line, in the final paragraph. Keys
repeat: a batch emits one `Member:` per recipe. Values are folded to a
single line before they are written -- a decision note is operator text,
and a newline inside one would otherwise forge further trailers that a
reader would attribute to designer. Everything is ASCII, per the
workspace rule.

## Trailer vocabulary

| Trailer | Source | Present |
| --- | --- | --- |
| `Recipe` | `targets.name` | single |
| `Version` | promoted `recipe.toml` (`<version>-<release>`) | single |
| `Closure` | `closures.name` | always |
| `Plan` | `targets.plan_id` | planned sets |
| `Origin` | `targets.origin` | single |
| `Cause` | `targets.cause` | when the origin has one |
| `Proposal` / `Target` / `Attempt` | journal ids | single |
| `Build-Run` / `Build-Job` | `attempts.run_id` / `job_id` | when recorded |
| `Recipe-Digest` | `attempts.recipe_digest` | when recorded |
| `Source-Shas` | `promote::source_sha_set` | when the recipe has sources |
| `License` / `License-Scan` | `license_scans.aggregate` / `scan_id` | when scanned |
| `Malware-Scan` | malware journal id | when the criterion is on |
| `Edited-By` | the operator who edited the winning candidate | when edited |
| `Decision-Note` | `proposals.decision_note` | when given |
| `Pull-Request` | `target_credits.pull_request` | single, when credited |
| `Co-authored-by` | `target_credits` contributor | batch, one per distinct contributor |
| `Abi-Override` | the override reason on the note | when overridden |
| `Approved-By` | token `name` + `email` | always |
| `Approver-Sub` | token `sub` | always |
| `Member` | `key=value` per recipe, in place of the per-recipe fields | batch |

`Origin` is the target's attribution vocabulary, unchanged:
`operator`, `upstream-watcher`, `converger`, `cve-watcher`, `abi`.
`Cause` is the origin-specific fact -- CVE ids, a soname vector, the
consumer a dep was expanded for -- and is data, not prose.

Absent trailers mean absent facts. A reader must not infer a default
from a missing line; the journal is where an unrecorded field is
chased.

## Identity

**Author is the approver**, from the `name` and `email` claims on the
verified token that approved it -- unless the work came from someone
else. A target filed with a contributor credit (`candidate_submit`
`contributor`, `Name <email>`, kept in `target_credits`) is authored by
that contributor when it promotes alone; the approver still signs it
off in `Approved-By` and `Approver-Sub`. A batch keeps the approver as
author and names each distinct contributor in a `Co-authored-by`
trailer, the spelling forges read. The credit is a fact about the
candidate, so a re-file replaces it like it replaces `Origin`.

A credited pull request (`pull_request`, its full URL) is linked twice:
a `Pull-Request` trailer, and a `Closes <url>` line in the prose. Once
pushed, the full URL puts a cross-reference on the request, but a
commit keyword closes only issues: Forgejo (12) skips a pull request.
The request is closed by marking it manually merged at the promotion
commit -- the PR's "manually merged" action, or `POST
/repos/{owner}/{repo}/pulls/{n}/merge` with `Do: manually-merged` and
`MergeCommitID` -- which needs the repository's "allow manual merge"
setting. Designer never talks to the forge; that step is the
operator's, after the push. A batch carries one `Closes` line per
credited request. **Committer is the designer
instance**, from `[git] committer_name` / `committer_email`. Git has
two identity slots and this event has two actors: a human decided, a
machine wrote. Recording both is the honest split, and it is why the
committer is configuration rather than a constant.

A token carrying no `name`/`email` cannot approve into a committing
registry. `sub` names an account, not a person, and an unattributable
commit cannot be corrected after the fact.

**Dates come from the journal decision timestamp**, not the clock, so
replaying a promotion from the same journal state reproduces the same
commit object.

Commits are unsigned. See
[governance.md](governance.md) for where signing sits.

## Refusals

A promotion into a committing registry refuses when:

- the repository is not on a branch, or a merge, rebase, cherry-pick,
  revert or bisect is in progress;
- any path it would write is dirty -- modified, staged, or untracked --
  `registry.toml` included. The commit stages those paths wholesale and
  cannot distinguish an operator's edit from its own. The exception is a
  baseline recipe with no upstream tarball, whose candidate *is* its
  canonical directory and is therefore dirty by construction;
- the approver's token carries no identity;
- the registry is `git = "required"` and its root is not in a
  repository;
- the branch moved between the preflight and the commit -- reported,
  never clobbered;
- the committed blobs do not match the bytes on disk. Rather than
  enumerate the ways a repository can rewrite content on the way in --
  a `.gitattributes` filter, eol conversion, a normalization -- the
  commit is read back and compared.

The dirty-tree refusal has a real adoption cost: a registry that has
accumulated hand edits cannot take a promotion until they are committed
or reverted. That is deliberate. The alternative is a commit that
silently carries someone else's work under an approver's name.

## Rollback commits

An operator who takes a published build back (dispatch-tui's rollback
tab) commits the recipe it returns to. The commit restores
`recipes/<name>` exactly as an earlier commit recorded it, and nothing
else: never a `git revert` of the promotion, because a promotion
commit routinely carries a whole batch and reverting it would take
every other member back too.

The content comes out of history, not the working tree: the caller
reads the tree an earlier commit recorded under the recipe, writes it
over the recipe directory, and commits that through the same private
index, guards and `verify_tree` read-back as a promotion. The same
refusals apply, the dirty pathspec included.

Subject is `<recipe>: roll back to <version>-<release>`. Trailers:

| Trailer | Value |
| --- | --- |
| `Recipe` | the recipe name |
| `Version` | the `<version>-<release>` restored |
| `Rolled-Back-From` | the `<version>-<release>` the registry held before |
| `Restored-From` | the commit whose tree was restored |
| `Repo` | the stage repo the rollback was for |

**Author is the operator** running the console (the sudo user when
there is one), **committer is `dispatch-tui`**, and the date is the
clock: no journal decision stands behind it to replay.

## What this is not

- **Not a push.** The commit lands on the checked-out branch of a local
  registry and stops. Publishing is a human act over a whole branch.
- **Not a merge, rebase, or checkout.** The only ref a promotion moves
  is the checked-out branch, and it never restores a working tree: git
  cannot restore untracked content a promotion overwrote, so file-level
  undo stays with designer's rollback ledger.
- **Not an un-promote.** Designer has no verb that takes a canonical
  write back. Reverting is a commit, and needs the same human gate the
  promotion had: that is the operator's [rollback
  commit](#rollback-commits), not anything designer does.
