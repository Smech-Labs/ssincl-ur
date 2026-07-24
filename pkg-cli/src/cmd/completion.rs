use clap::CommandFactory;

use crate::cli::{Cli, CompletionArgs};
use crate::cmd::{Ctx, Error};

pub fn run(_ctx: &Ctx, args: CompletionArgs) -> Result<(), Error> {
    let mut cmd = Cli::command();
    clap_complete::generate(args.shell, &mut cmd, "pkg", &mut std::io::stdout());
    Ok(())
}
