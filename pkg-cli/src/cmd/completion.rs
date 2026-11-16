use clap::CommandFactory;

use crate::cli::{Cli, CompletionArgs};
use crate::cmd::{Ctx, Error};

/// Package words go to `pkg __complete`, which knows what is installed and
/// what the cached index holds; anything it declines falls through to the
/// static `_pkg`. Registered after clap's script so it replaces its binding.
const BASH_PACKAGES: &str = r#"
_pkg_packages() {
    local out
    if out=$("$1" __complete -- "${COMP_LINE:0:COMP_POINT}" 2>/dev/null); then
        local IFS=$'\n'
        COMPREPLY=($out)
        if [[ ${#COMPREPLY[@]} -eq 1 && ${COMPREPLY[0]} == */ ]]; then
            compopt -o nospace
        fi
        return 0
    fi
    _pkg "$@"
}

if [[ "${BASH_VERSINFO[0]}" -eq 4 && "${BASH_VERSINFO[1]}" -ge 4 || "${BASH_VERSINFO[0]}" -gt 4 ]]; then
    complete -F _pkg_packages -o nosort -o bashdefault -o default pkg
else
    complete -F _pkg_packages -o bashdefault -o default pkg
fi
"#;

pub fn run(_ctx: &Ctx, args: CompletionArgs) -> Result<(), Error> {
    let mut cmd = Cli::command();
    let mut out = std::io::stdout();
    clap_complete::generate(args.shell, &mut cmd, "pkg", &mut out);
    if args.shell == clap_complete::Shell::Bash {
        use std::io::Write;
        let _ = out.write_all(BASH_PACKAGES.as_bytes());
    }
    Ok(())
}
