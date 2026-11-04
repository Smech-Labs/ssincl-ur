//! The promotion commit's message, built from the journal.
//!
//! Every fact here is already recorded at the moment of the accept;
//! this only decides which ones a reader of the registry's history
//! needs and how they are spelled. The contract is
//! `docs/design/registry-git.md`, and it is a contract: tooling greps
//! these trailers.
//!
//! Split out of `promote.rs` because it is pure -- journal in, message
//! out -- and because that file is long enough.

use std::path::Path;

use registry_git::Message;

use crate::Target;
use crate::model::Contributor;
use crate::error::Error;
use crate::journal::Journal;
use crate::rows::Proposal;

/// One member's share of a promotion commit.
pub(crate) struct MemberFacts {
    pub name: String,
    /// `<version>-<release>` of the recipe as promoted, read back from
    /// the canonical tree rather than the candidate: the copy is what
    /// landed, and `canonicalize_recipe_in_place` may have rewritten it.
    pub nvr: Option<String>,
    pub origin: &'static str,
    pub cause: Option<String>,
    pub proposal: Option<String>,
    pub target: String,
    pub attempt: Option<String>,
    pub run_id: Option<String>,
    pub job_id: Option<String>,
    pub recipe_digest: Option<String>,
    pub source_shas: Option<String>,
    pub license: Option<String>,
    pub license_scan: Option<String>,
    pub decision_note: Option<String>,
    /// Who saved over the candidate mid-review, when someone did. The
    /// bytes that landed then carry a human's edit and not only the
    /// loop's output, which is worth saying in the history.
    pub edited_by: Option<String>,
    pub closure: String,
    pub plan: Option<String>,
    pub contributor: Option<Contributor>,
    pub pull_request: Option<String>,
}

/// Read everything the commit will say about one member.
///
/// Missing facts stay missing. A trailer that is absent means the
/// journal had nothing to put there, and the reader chases it in the
/// journal rather than assuming a default -- so nothing here
/// substitutes a placeholder.
pub(crate) fn gather(
    journal: &Journal,
    target: &Target,
    dest_dir: &Path,
) -> Result<MemberFacts, Error> {
    let closure = journal
        .get_closure(&target.closure_id)?
        .map(|c| c.name)
        .unwrap_or_default();
    let proposal: Option<Proposal> = journal.approved_proposal_for_target(&target.id)?;
    let attempt = match proposal.as_ref() {
        Some(p) => journal.get_attempt(&p.winning_attempt_id)?,
        None => None,
    };
    let credit = journal.target_credit(&target.id)?;
    let nvr = crate::closure::recipe_nvr(dest_dir)
        .ok()
        .map(|(_, version, release)| format!("{version}-{release}"));
    let source_shas = crate::promote::source_sha_set(&dest_dir.join("recipe.toml")).ok();
    let scan = match source_shas.as_deref() {
        Some(shas) => journal.license_scan_for(&target.name, shas)?,
        None => None,
    };
    Ok(MemberFacts {
        name: target.name.clone(),
        nvr,
        origin: target.origin.as_str(),
        cause: target.cause.clone(),
        proposal: proposal.as_ref().map(|p| p.id.as_str().to_string()),
        target: target.id.as_str().to_string(),
        attempt: attempt.as_ref().map(|a| a.id.as_str().to_string()),
        run_id: attempt.as_ref().and_then(|a| a.run_id.clone()),
        job_id: attempt.as_ref().and_then(|a| a.job_id.clone()),
        recipe_digest: attempt.as_ref().and_then(|a| a.recipe_digest.clone()),
        source_shas: source_shas.filter(|s| !s.is_empty()),
        license: scan.as_ref().map(|s| s.aggregate.clone()),
        license_scan: scan.as_ref().map(|s| s.scan_id.clone()),
        decision_note: proposal.and_then(|p| p.decision_note),
        edited_by: journal.last_candidate_editor(&target.id)?,
        closure,
        plan: target.plan_id.clone(),
        contributor: credit.contributor,
        pull_request: credit.pull_request,
    })
}

/// Who authors the commit in place of the approver: a lone member's
/// contributor. A batch is the approver's act; its contributors are
/// co-authors.
pub(crate) fn author(members: &[MemberFacts]) -> Option<&Contributor> {
    match members {
        [only] => only.contributor.as_ref(),
        _ => None,
    }
}

/// The commit message for a promotion of `members`.
///
/// One member spells its facts out as trailers; a batch repeats a
/// `Member:` line instead, because a reader of a 44-member flush wants
/// the set, and per-member detail stays one journal query away.
pub(crate) fn message(members: &[MemberFacts], approver: &str, sub: &str) -> Message {
    match members {
        [only] => single(only, approver, sub),
        many => batch(many, approver, sub),
    }
}

fn single(m: &MemberFacts, approver: &str, sub: &str) -> Message {
    let subject = match &m.nvr {
        Some(nvr) => format!("{}: {nvr}", m.name),
        None => m.name.clone(),
    };
    let mut msg = Message::new(subject).body_line(prose(m));
    if let Some(pr) = &m.pull_request {
        msg = msg.body_line(format!("Closes {pr}"));
    }
    let msg = msg
        .trailer("Recipe", &m.name)
        .trailer_opt("Version", m.nvr.as_deref())
        .trailer("Closure", &m.closure)
        .trailer_opt("Plan", m.plan.as_deref())
        .trailer("Origin", m.origin)
        .trailer_opt("Cause", m.cause.as_deref())
        .trailer_opt("Proposal", m.proposal.as_deref())
        .trailer("Target", &m.target)
        .trailer_opt("Attempt", m.attempt.as_deref())
        .trailer_opt("Build-Run", m.run_id.as_deref())
        .trailer_opt("Build-Job", m.job_id.as_deref())
        .trailer_opt("Recipe-Digest", m.recipe_digest.as_deref())
        .trailer_opt("Source-Shas", m.source_shas.as_deref())
        .trailer_opt("License", m.license.as_deref())
        .trailer_opt("License-Scan", m.license_scan.as_deref())
        .trailer_opt("Edited-By", m.edited_by.as_deref())
        .trailer_opt("Decision-Note", m.decision_note.as_deref())
        .trailer_opt("Pull-Request", m.pull_request.as_deref());
    with_approver(msg, approver, sub)
}

fn batch(members: &[MemberFacts], approver: &str, sub: &str) -> Message {
    let closure = members.first().map(|m| m.closure.as_str()).unwrap_or_default();
    let plan = members.iter().find_map(|m| m.plan.clone());
    let subject = match &plan {
        Some(p) => format!("flush {} members of plan {p}", members.len()),
        None => format!("flush {} members of closure {closure}", members.len()),
    };
    let mut msg = Message::new(subject).body_line(format!(
        "Closure '{closure}', {} members, landing together.",
        members.len()
    ));
    for m in members {
        msg = msg.body_line(format!(
            "  {:<24} {:<12} {}",
            m.name,
            m.nvr.as_deref().unwrap_or("-"),
            m.origin
        ));
    }
    let mut prs: Vec<&str> = Vec::new();
    for pr in members.iter().filter_map(|m| m.pull_request.as_deref()) {
        if !prs.contains(&pr) {
            prs.push(pr);
        }
    }
    for pr in &prs {
        msg = msg.body_line(format!("Closes {pr}"));
    }
    msg = msg
        .trailer("Closure", closure)
        .trailer_opt("Plan", plan.as_deref());
    for m in members {
        msg = msg.trailer("Member", member_line(m));
    }
    let mut seen: Vec<&str> = Vec::new();
    for c in members.iter().filter_map(|m| m.contributor.as_ref()) {
        if !seen.contains(&c.email.as_str()) {
            seen.push(&c.email);
            msg = msg.trailer("Co-authored-by", c.ident());
        }
    }
    with_approver(msg, approver, sub)
}

fn with_approver(msg: Message, approver: &str, sub: &str) -> Message {
    msg.trailer("Approved-By", approver).trailer("Approver-Sub", sub)
}

/// The one-line why, ahead of the trailers, for a reader who is
/// scanning `git log` rather than parsing it.
fn prose(m: &MemberFacts) -> String {
    let why = match (m.origin, m.cause.as_deref()) {
        ("upstream-watcher", Some(c)) => format!("Upstream bump, {c}."),
        ("upstream-watcher", None) => "Routine upstream bump.".to_string(),
        ("cve-watcher", Some(c)) => format!("Security bump for {c}."),
        ("abi", Some(c)) => format!("ABI rebuild against {c}."),
        ("abi", None) => "ABI rebuild.".to_string(),
        ("converger", Some(c)) => format!("Dependency expansion {c}."),
        ("converger", None) => "Dependency expansion.".to_string(),
        (_, Some(c)) => format!("Filed by hand, {c}."),
        (_, None) => "Filed by hand.".to_string(),
    };
    format!("{why} Promoted from designer closure '{}'.", m.closure)
}

fn member_line(m: &MemberFacts) -> String {
    let mut parts = vec![format!("name={}", m.name)];
    let mut push = |k: &str, v: Option<&str>| {
        if let Some(v) = v.map(str::trim).filter(|v| !v.is_empty()) {
            parts.push(format!("{k}={v}"));
        }
    };
    push("nvr", m.nvr.as_deref());
    push("origin", Some(m.origin));
    push("cause", m.cause.as_deref());
    push("proposal", m.proposal.as_deref());
    push("target", Some(&m.target));
    push("attempt", m.attempt.as_deref());
    push("job", m.job_id.as_deref());
    push("digest", m.recipe_digest.as_deref());
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_git::parse_trailers;

    fn facts(name: &str) -> MemberFacts {
        MemberFacts {
            name: name.into(),
            nvr: Some("1.3.1-2".into()),
            origin: "upstream-watcher",
            cause: Some("1.3.0 -> 1.3.1".into()),
            proposal: Some("01JBQ".into()),
            target: "01JBP".into(),
            attempt: Some("01JBA".into()),
            run_id: Some("run-1".into()),
            job_id: Some("4711".into()),
            recipe_digest: Some("sha256:9f3a".into()),
            source_shas: Some("sha256:1c2d".into()),
            license: Some("Zlib".into()),
            license_scan: Some("01JB9".into()),
            decision_note: None,
            edited_by: None,
            closure: "gnome-49".into(),
            plan: None,
            contributor: None,
            pull_request: None,
        }
    }

    fn credited(name: &str, who: &str, pr: &str) -> MemberFacts {
        MemberFacts {
            contributor: Some(Contributor::parse(who).unwrap()),
            pull_request: Some(pr.into()),
            ..facts(name)
        }
    }

    #[test]
    fn a_credited_single_promotion_closes_its_pull_request_and_names_its_author() {
        let pr = "https://code.example/sofar/registry-common/pulls/3";
        let members = [credited("capstone", "Dan P <1+dp@users.noreply.github.com>", pr)];
        let m = message(&members, "Auke Kok <sofar@foo-projects.org>", "auke");
        let rendered = m.render().unwrap();
        assert!(rendered.contains(&format!("\nCloses {pr}\n")), "{rendered}");
        let t = trailers(&m);
        assert_eq!(value(&t, "Pull-Request"), Some(pr));
        assert_eq!(value(&t, "Approved-By"), Some("Auke Kok <sofar@foo-projects.org>"));
        assert_eq!(value(&t, "Co-authored-by"), None);
        assert_eq!(
            author(&members).map(Contributor::ident).as_deref(),
            Some("Dan P <1+dp@users.noreply.github.com>")
        );
    }

    #[test]
    fn an_uncredited_promotion_is_authored_by_the_approver_and_closes_nothing() {
        let members = [facts("zlib")];
        assert!(author(&members).is_none());
        let rendered = message(&members, "A <a@b>", "a").render().unwrap();
        assert!(!rendered.contains("Closes"), "{rendered}");
        assert_eq!(value(&parse_trailers(&rendered), "Pull-Request"), None);
    }

    #[test]
    fn a_batch_co_credits_each_contributor_once_and_closes_each_request() {
        let pr = "https://code.example/o/r/pulls/3";
        let members = [
            credited("a", "Dan P <dp@x.org>", pr),
            credited("b", "Dan P <dp@x.org>", pr),
            credited("c", "Eve Q <eq@x.org>", "https://code.example/o/r/pulls/4"),
            facts("d"),
        ];
        assert!(author(&members).is_none(), "a batch stays the approver's");
        let m = message(&members, "A <a@b>", "a");
        let rendered = m.render().unwrap();
        assert_eq!(rendered.matches("Closes https://code.example/o/r/pulls/3\n").count(), 1, "{rendered}");
        assert!(rendered.contains("Closes https://code.example/o/r/pulls/4\n"), "{rendered}");
        let co: Vec<_> = trailers(&m)
            .into_iter()
            .filter(|(k, _)| k == "Co-authored-by")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(co, ["Dan P <dp@x.org>", "Eve Q <eq@x.org>"]);
    }

    fn trailers(m: &Message) -> Vec<(String, String)> {
        parse_trailers(&m.render().unwrap())
    }

    fn value<'a>(t: &'a [(String, String)], key: &str) -> Option<&'a str> {
        t.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    #[test]
    fn a_single_promotion_names_the_recipe_and_its_nvr() {
        let m = message(&[facts("zlib")], "Auke Kok <sofar@foo-projects.org>", "auke");
        let rendered = m.render().unwrap();
        assert!(rendered.starts_with("zlib: 1.3.1-2\n"), "{rendered}");
        assert!(rendered.contains("Upstream bump, 1.3.0 -> 1.3.1."), "{rendered}");

        let t = trailers(&m);
        assert_eq!(value(&t, "Recipe"), Some("zlib"));
        assert_eq!(value(&t, "Origin"), Some("upstream-watcher"));
        assert_eq!(value(&t, "Cause"), Some("1.3.0 -> 1.3.1"));
        assert_eq!(value(&t, "Build-Job"), Some("4711"));
        assert_eq!(value(&t, "License-Scan"), Some("01JB9"));
        assert_eq!(
            value(&t, "Approved-By"),
            Some("Auke Kok <sofar@foo-projects.org>")
        );
        assert_eq!(value(&t, "Approver-Sub"), Some("auke"));
    }

    #[test]
    fn an_absent_fact_is_an_absent_trailer_not_a_placeholder() {
        let mut f = facts("zlib");
        f.job_id = None;
        f.license = None;
        f.cause = None;
        let t = trailers(&message(&[f], "A B <a@b>", "a"));
        assert!(value(&t, "Build-Job").is_none());
        assert!(value(&t, "License").is_none());
        assert!(value(&t, "Cause").is_none());
        assert_eq!(value(&t, "Recipe"), Some("zlib"));
    }

    #[test]
    fn a_batch_carries_one_member_trailer_per_recipe() {
        let mut a = facts("ripgrep");
        a.plan = Some("rustplan:9f3a".into());
        let mut b = facts("serde");
        b.plan = Some("rustplan:9f3a".into());
        b.origin = "abi";
        b.cause = Some("rustlib:serde".into());
        let m = message(&[a, b], "A B <a@b>", "a");
        let rendered = m.render().unwrap();
        assert!(
            rendered.starts_with("flush 2 members of plan rustplan:9f3a\n"),
            "{rendered}"
        );
        assert!(rendered.contains("  ripgrep"), "the table is for humans: {rendered}");

        let t = trailers(&m);
        let members: Vec<&str> = t
            .iter()
            .filter(|(k, _)| k == "Member")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(members.len(), 2);
        assert!(members[0].starts_with("name=ripgrep nvr=1.3.1-2 origin=upstream-watcher"));
        assert!(members[1].contains("origin=abi cause=rustlib:serde"));
        assert_eq!(value(&t, "Plan"), Some("rustplan:9f3a"));
        assert!(value(&t, "Recipe").is_none(), "per-recipe fields give way");
    }

    #[test]
    fn a_batch_with_no_plan_names_its_closure() {
        let m = message(&[facts("a"), facts("b")], "A B <a@b>", "a");
        assert!(
            m.render().unwrap().starts_with("flush 2 members of closure gnome-49\n"),
            "{}",
            m.render().unwrap()
        );
    }

    #[test]
    fn the_prose_line_says_why_for_each_origin() {
        for (origin, cause, want) in [
            ("cve-watcher", Some("CVE-2026-0001"), "Security bump for CVE-2026-0001."),
            ("abi", Some("soname:libz.so.1"), "ABI rebuild against soname:libz.so.1."),
            ("converger", None, "Dependency expansion."),
            ("operator", None, "Filed by hand."),
        ] {
            let mut f = facts("zlib");
            f.origin = origin;
            f.cause = cause.map(str::to_string);
            assert!(prose(&f).starts_with(want), "{origin}: {}", prose(&f));
        }
    }

    #[test]
    fn an_operator_edit_is_named_in_the_history() {
        let mut f = facts("zlib");
        f.edited_by = Some("auke".into());
        let t = trailers(&message(&[f], "A B <a@b>", "a"));
        assert_eq!(value(&t, "Edited-By"), Some("auke"));
    }

    #[test]
    fn a_note_with_a_newline_cannot_forge_an_approver() {
        let mut f = facts("zlib");
        f.decision_note = Some("fine\nApproved-By: Someone Else <e@x>".into());
        let t = trailers(&message(&[f], "Auke Kok <sofar@foo-projects.org>", "auke"));
        assert_eq!(
            value(&t, "Approved-By"),
            Some("Auke Kok <sofar@foo-projects.org>")
        );
        assert_eq!(t.iter().filter(|(k, _)| k == "Approved-By").count(), 1);
    }
}
