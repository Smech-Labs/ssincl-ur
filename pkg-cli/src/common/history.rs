//! The CLI side of transaction history: who and what each transaction is,
//! and the housekeeping after one commits. Spec: docs/design/history.md.

use pkg_state::TxnContext;

use crate::cmd::Ctx;

/// The context a subcommand's transaction is recorded under: `kind` is the
/// subcommand, the command the argv as invoked.
pub fn context(kind: &str) -> TxnContext {
    let uid = rustix::process::getuid();
    let sudo_user = if uid.is_root() {
        std::env::var("SUDO_USER").ok().filter(|s| !s.is_empty())
    } else {
        None
    };
    TxnContext {
        command: Some(command_line(std::env::args_os())),
        user: Some(user_name(uid.as_raw(), "/etc/passwd")),
        sudo_user,
        ..TxnContext::new(kind)
    }
}

pub fn apply_options(
    kind: &str,
    force: bool,
    roots: pkg_state::RootsEdit,
) -> pkg_install::ApplyOptions {
    pkg_install::ApplyOptions {
        force,
        context: context(kind),
        roots,
        ..Default::default()
    }
}

/// After a committed transaction: say so if the log line was lost, and prune
/// history to `[history]`. Neither undoes the transaction, so both warn.
pub fn after_commit(ctx: &Ctx, result: &pkg_install::TxResult) {
    if let Some(why) = &result.log_failure {
        eprintln!("warning: transaction committed, but /var/log/pkg.log was not written: {why}");
    }
    if result.seq.is_some() {
        prune(ctx);
    }
}

pub fn prune(ctx: &Ctx) {
    let pruned = pkg_state::open(&ctx.state_root).and_then(|mut s| s.prune_history(ctx.history));
    if let Err(e) = pruned {
        eprintln!("warning: could not prune transaction history: {e}");
    }
}

/// argv joined with spaces, each argument quoted only when a shell would
/// need it, so the log line reads back as the command that was typed. OsStr,
/// because `std::env::args` panics on a non-UTF-8 argument, and this runs
/// after the downloads, before the commit.
pub fn command_line<A: Into<std::ffi::OsString>>(args: impl IntoIterator<Item = A>) -> String {
    args.into_iter()
        .map(|a| a.into().to_string_lossy().into_owned())
        .enumerate()
        .map(|(i, a)| {
            let a = if i == 0 {
                std::path::Path::new(&a)
                    .file_name()
                    .map_or(a.clone(), |n| n.to_string_lossy().into_owned())
            } else {
                a
            };
            quote(&a)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn quote(a: &str) -> String {
    let plain = !a.is_empty()
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=+:@%,^".contains(&b));
    if plain {
        a.to_string()
    } else {
        format!("'{}'", a.replace('\'', "'\\''"))
    }
}

// No getpwuid: it is libc and unsafe here. A uid /etc/passwd does not name
// (a container without one) is recorded by number.
fn user_name(uid: u32, passwd: &str) -> String {
    std::fs::read_to_string(passwd)
        .ok()
        .and_then(|text| {
            text.lines().find_map(|l| {
                let mut f = l.split(':');
                let name = f.next()?;
                (f.nth(1)?.parse::<u32>().ok()? == uid).then(|| name.to_string())
            })
        })
        .unwrap_or_else(|| format!("uid {uid}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_quotes_only_what_a_shell_would_need() {
        let args = ["/usr/bin/pkg", "install", "vim/man", "+console", "a b", "it's", ""];
        assert_eq!(
            command_line(args.iter().map(|s| s.to_string())),
            "pkg install vim/man +console 'a b' 'it'\\''s' ''"
        );
    }

    #[test]
    fn command_line_takes_a_non_utf8_argument_without_panicking() {
        use std::os::unix::ffi::OsStringExt;
        let args = [
            std::ffi::OsString::from("pkg"),
            "--state-root".into(),
            std::ffi::OsString::from_vec(b"/tmp/\xffstate".to_vec()),
        ];
        assert_eq!(command_line(args), "pkg --state-root '/tmp/\u{fffd}state'");
    }

    #[test]
    fn user_name_reads_passwd_and_falls_back_to_the_number() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("passwd");
        std::fs::write(&p, "root:x:0:0::/root:/bin/sh\nsofar:x:1000:1000::/home/sofar:/bin/sh\n")
            .unwrap();
        let p = p.to_str().unwrap();
        assert_eq!(user_name(1000, p), "sofar");
        assert_eq!(user_name(0, p), "root");
        assert_eq!(user_name(4242, p), "uid 4242");
        assert_eq!(user_name(0, "/nonexistent/passwd"), "uid 0");
    }
}
