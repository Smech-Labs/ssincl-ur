#[test]
fn help_snapshots() {
    trycmd::TestCases::new().case("tests/cmd/*.toml");
}
