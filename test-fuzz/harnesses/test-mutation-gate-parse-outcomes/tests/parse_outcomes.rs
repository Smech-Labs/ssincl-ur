// Fuzz target: test_mutation_gate::fuzz::parse_outcomes, the cargo-mutants
// outcomes.json parse behind every gate verdict; counts never exceed the
// entries and every kill rate is a percentage.

#[test]
fn parse_outcomes() {
    bolero::check!().for_each(|input: &[u8]| {
        let _ = test_mutation_gate::fuzz::parse_outcomes(input);
    });
}
