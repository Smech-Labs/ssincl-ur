// Fuzz target: pkg_state::fuzz::plan_read, the plan.toml parse and id
// validation recovery runs at every open before it removes or renames
// anything under installed/. An accepted plan that escapes is the bug.

#[test]
fn plan_read() {
    bolero::check!().for_each(|input: &[u8]| {
        let _ = pkg_state::fuzz::plan_read(input);
    });
}
