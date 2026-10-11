// Fuzz target: test_mutation_gate::fuzz::parse_schedule, the ci/schedule.toml
// load; an accepted schedule is non-empty, unique by id, targets <= 100.

#[test]
fn parse_schedule() {
    bolero::check!().for_each(|input: &[u8]| {
        let _ = test_mutation_gate::fuzz::parse_schedule(input);
    });
}
