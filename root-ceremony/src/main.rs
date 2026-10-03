use std::io::IsTerminal;
use std::process::ExitCode;
use std::time::SystemTime;

use root_ceremony::cli::{self, Opts};
use root_ceremony::keyfile::DEFAULT_KDF;
use root_ceremony::term::{Script, Term, Tty};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = Opts { kdf: DEFAULT_KDF, now: SystemTime::now() };
    let result = if std::io::stdin().is_terminal() {
        match Tty::open() {
            Ok(mut tty) => cli::run(&args, &mut tty as &mut dyn Term, &opts),
            Err(e) => Err(e),
        }
    } else {
        let mut script = Script::new(std::io::stdin().lock(), std::io::stdout().lock());
        cli::run(&args, &mut script, &opts)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("root-ceremony: {e}");
            ExitCode::FAILURE
        }
    }
}
