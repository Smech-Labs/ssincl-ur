//! PID 1 in the initramfs. All of the work is in the library; this is the
//! part that cannot be unit-tested because it must not return.

use std::path::Path;

fn main() -> ! {
    match live_init::run(Path::new("/sys/class/block"), Path::new("/dev")) {
        Ok(never) => match never {},
        Err(e) => fail(&e.to_string()),
    }
}

/// Report and stop.
///
/// Panicking in PID 1 gets the process killed and the kernel panics with
/// "Attempted to kill init", which buries the actual reason under a stack
/// trace nobody can scroll back to. Printing the reason and then sleeping
/// leaves it on screen; the kernel's own panic follows only if the operator
/// does nothing.
fn fail(reason: &str) -> ! {
    eprintln!("live-init: {reason}");
    eprintln!("live-init: cannot continue; powering off is safe");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}
