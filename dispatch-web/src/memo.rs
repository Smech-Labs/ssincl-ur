//! The bounded insert every per-path memo in this crate shares.

use std::collections::HashMap;
use std::hash::Hash;

/// Empty the map once it holds `max` entries, then insert: a long-lived
/// server's memo stays bounded however many paths it is asked about.
pub(crate) fn insert_bounded<K: Eq + Hash, V>(map: &mut HashMap<K, V>, max: usize, key: K, value: V) {
    if map.len() >= max {
        map.clear();
    }
    map.insert(key, value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_map_is_emptied_before_the_next_insert() {
        let mut m = HashMap::new();
        insert_bounded(&mut m, 2, "a", 1);
        insert_bounded(&mut m, 2, "b", 2);
        assert_eq!(m.len(), 2);
        insert_bounded(&mut m, 2, "c", 3);
        assert_eq!(m, HashMap::from([("c", 3)]));
    }
}
