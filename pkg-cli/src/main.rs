#![deny(unsafe_code)]

use std::process::ExitCode;

use pkg_cli::{cli, cmd, output};

fn main() -> ExitCode {
    reset_sigpipe();
    // Outside clap so the completion script clap generates never lists it.
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|a| a == "__complete") {
        let line = args.skip_while(|a| a != "--").nth(1).unwrap_or_default();
        return cmd::complete::run(&line.to_string_lossy());
    }
    let cli = match <cli::Cli as clap::Parser>::try_parse() {
        Ok(cli) => cli,
        Err(e) => return argument_error(e),
    };
    let json = cli.json;
    // Undeclared directories (extraction parents, var/lib/pkg, whatever a
    // trigger tool creates, a build's staging tree) take the umask; pin it so
    // the bytes do not depend on who ran it. 022 is what the dispatcher units
    // run with, so a rebuild under 077 would diverge on modes alone, and a
    // root shell with 077 left installed/<pkg>/ unreadable to `pkg list`.
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let report_panic = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report_panic(info);
        eprintln!("{}", output::version_line());
    }));
    match cmd::dispatch(cli) {
        // The command decides its own code: `check-update` distinguishes
        // "nothing to do" from "updates available" without either being a
        // failure. Everything else returns SUCCESS.
        Ok(code) => code,
        Err(e) => {
            output::report_error(&e, json);
            ExitCode::FAILURE
        }
    }
}

/// SIG_DFL so a closed pipe ends us like grep instead of println! panicking on
/// EPIPE; dying mid-transaction is the crash the store already recovers from.
#[allow(unsafe_code)]
fn reset_sigpipe() {
    // Safety: signal(2) with SIG_DFL has no preconditions; called once before any I/O.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

/// clap fails before `cli.json` exists, so a `--json` run is spotted on the
/// raw arguments to keep its errors inside the JSON envelope.
fn argument_error(e: clap::Error) -> ExitCode {
    use clap::error::ErrorKind;
    let informational = matches!(
        e.kind(),
        ErrorKind::DisplayHelp
            | ErrorKind::DisplayVersion
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    );
    let json = std::env::args_os().skip(1).take_while(|a| a != "--").any(|a| a == "--json");
    if informational {
        e.exit();
    }
    if !json {
        let _ = e.print();
        eprintln!("{}", output::version_line());
        return ExitCode::from(e.exit_code() as u8);
    }
    let message = e.to_string();
    let message = message.trim().strip_prefix("error: ").unwrap_or(message.trim());
    eprintln!(
        "{}",
        serde_json::json!({ "ok": false, "error": message, "version": version_stamp::VERSION })
    );
    ExitCode::from(2)
}
