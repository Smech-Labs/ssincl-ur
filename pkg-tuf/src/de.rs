//! Deserialization helpers for TUF role maps.
//!
//! `serde_json` by default silently accepts duplicate keys in a JSON
//! object and resolves them by taking the last value -- a classic TUF
//! "ambiguous parse" attack vector. A malicious producer can ship
//! `{"targets": {good}, "targets": {bad}}` where different parsers (or
//! even the same parser at different times) may resolve the duplicate
//! differently. Every `BTreeMap<String, _>` field exposed on a role
//! body is keyed by attacker-controlled strings, so each needs the
//! same defense.
//!
//! `unique_btreemap` and `unique_btreemap_opt` are
//! `#[serde(deserialize_with = ...)]` shims that walk the JSON map via
//! a custom visitor and refuse to insert the same key twice. The
//! refusal surfaces as `Error::Json` with a `"duplicate key: ..."`
//! message; the canonical signing bytes never reach the duplicate
//! semantics in the first place.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};

pub(crate) fn unique_btreemap<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    deserializer.deserialize_map(UniqueMapVisitor::<V>(PhantomData))
}

pub(crate) fn unique_btreemap_opt<'de, D, V>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, V>>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    deserializer.deserialize_option(UniqueMapOptVisitor::<V>(PhantomData))
}

struct UniqueMapVisitor<V>(PhantomData<V>);

impl<'de, V: Deserialize<'de>> Visitor<'de> for UniqueMapVisitor<V> {
    type Value = BTreeMap<String, V>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object with unique keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out: BTreeMap<String, V> = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate key: {key}")));
            }
            let value = map.next_value::<V>()?;
            out.insert(key, value);
        }
        Ok(out)
    }
}

struct UniqueMapOptVisitor<V>(PhantomData<V>);

impl<'de, V: Deserialize<'de>> Visitor<'de> for UniqueMapOptVisitor<V> {
    type Value = Option<BTreeMap<String, V>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("null or a JSON object with unique keys")
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
        let m = unique_btreemap::<D2, V>(d)?;
        Ok(Some(m))
    }
}
