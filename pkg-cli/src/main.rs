use std::process::ExitCode;

use pkg_cli::{cli, cmd, output};

fn main() -> ExitCode {
    let cli = <cli::Cli as clap::Parser>::parse();
    let json = cli.json;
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
