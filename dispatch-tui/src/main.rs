use dispatch_tui::cli::{self, Io};
use dispatch_tui::client::Uds;
use dispatch_tui::term;
use dispatch_tui::ui::App;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut io = Io {
        out: &mut std::io::stdout(),
        err: &mut std::io::stderr(),
    };
    let root = match cli::take_root(&mut args) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let layout = deploy_env::Layout::from_root_arg(root);
    let api = Uds::new(&layout);
    if args.is_empty() {
        return interactive(&api, &layout);
    }
    cli::run(&args, &api, &layout, &mut io)
}

fn interactive(api: &Uds, layout: &deploy_env::Layout) -> ExitCode {
    let socket = api.socket().display().to_string();
    let _raw = match term::Raw::enter() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("dispatch-tui: not a terminal ({e}); try `dispatch-tui status`");
            return ExitCode::FAILURE;
        }
    };
    match App::new(api, socket, layout.clone()).run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            drop(_raw);
            eprintln!("dispatch-tui: {}", dispatch_tui::style::plain(&e.to_string()));
            ExitCode::FAILURE
        }
    }
}
