use std::process::ExitCode;

mod cli;
mod cmd;
mod common;
mod output;

fn main() -> ExitCode {
    let cli = <cli::Cli as clap::Parser>::parse();
    let json = cli.json;
    match cmd::dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            output::report_error(&e, json);
            ExitCode::FAILURE
        }
    }
}
