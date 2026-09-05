use std::borrow::Cow;
use std::io::Write;

use tar::{EntryType, Header};

use crate::bundle::{Closure, Sha256, TufSnapshot};
use crate::common::{manifest_key, sha256_of, validate_snapshot};
use crate::error::Error;

/// Serialize `closure` plus `tuf_snapshot` into a `.pkgtar` byte stream
/// written to `out`.
///
/// The tar entries are laid out exactly as the published repo:
/// `pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta` for each manifest,
/// `data/<sha[:2]>/<sha[2:4]>/<sha>` for each blob, plus
/// `metadata/{targets,snapshot,timestamp}.json` from the snapshot. Entry
/// order is sorted by path and tar headers carry zeroed timestamps and
/// ownership so byte-identical inputs round-trip to the same bundle
/// bytes. Compression: zstd inside the tar (level 0, matching
/// pkg-payload).
///
/// The writer validates, in order: every `payload.sha256` referenced
/// from any manifest in `closure.manifests` decodes as 64 hex chars and
/// matches a `data_blobs` entry; every blob's bytes hash to its key;
/// every blob's length matches its referencing manifest's
/// `payload.size`; each role JSON in the snapshot parses as the
/// expected pkg-tuf `Signed<T>` envelope. Validation runs to completion
/// before the first tar byte is emitted, so on error `out` is
/// untouched.
pub fn write_bundle<W: Write>(
    closure: &Closure,
    tuf_snapshot: &TufSnapshot,
    out: W,
) -> Result<(), Error> {
    validate_closure(closure)?;
    validate_snapshot(tuf_snapshot)?;

    let entries = collect_entries(closure, tuf_snapshot);
    emit_tar_zst(&entries, out)
}

fn validate_closure(closure: &Closure) -> Result<(), Error> {
    use std::collections::BTreeSet;
    // Track which blob keys are referenced by some manifest in the
    // closure so we can refuse orphan blobs in the second loop.
    // Pre-fix, validate_closure checked manifest -> data_blobs but
    // not the reverse: unreferenced blobs in data_blobs flowed
    // straight into the tar. That bloats bundles and lets a
    // loosely-constructed Closure smuggle arbitrary bytes into a
    // self-verifying bundle -- the exact threat model `.pkgtar` is
    // built to close.
    let mut referenced: BTreeSet<Sha256> = BTreeSet::new();
    for m in &closure.manifests {
        let key = decode_payload_sha256(&m.payload.sha256)?;
        let bytes = closure
            .data_blobs
            .get(&key)
            .ok_or_else(|| Error::MissingBlob {
                sha256_hex: m.payload.sha256.clone(),
            })?;
        let actual_len = bytes.len() as u64;
        if actual_len != m.payload.size {
            return Err(Error::BlobSizeMismatch {
                sha256_hex: m.payload.sha256.clone(),
                expected: m.payload.size,
                actual: actual_len,
            });
        }
        referenced.insert(key);
    }
    for (key, bytes) in &closure.data_blobs {
        // Structural check first: a blob that no manifest in the
        // closure references shouldn't be in the bundle at all.
        // Closure constructors that over-include (e.g., a future
        // graph-walker shipping an entire repo's blob set) get
        // told to tighten up rather than silently bloating output.
        if !referenced.contains(key) {
            return Err(Error::OrphanBlob {
                sha256_hex: hex::encode(key),
            });
        }
        let actual = sha256_of(bytes);
        if actual != *key {
            return Err(Error::BlobHashMismatch {
                key_hex: hex::encode(key),
                actual_hex: hex::encode(actual),
            });
        }
    }
    Ok(())
}

fn decode_payload_sha256(hex_str: &str) -> Result<Sha256, Error> {
    // The data-blob layout (`data/<sha[:2]>/<sha[2:4]>/<sha>`, built
    // via repo_layout::data_target_key) is always lowercase-hex
    // because hex::encode emits lowercase. The
    // bundle's manifest is written verbatim into the tar via
    // pkg_format::canonical_bytes -- so if we accepted uppercase hex
    // here the bundle would end up internally inconsistent: a
    // lowercase blob path with an uppercase manifest reference to
    // the same content. Reject uppercase up front (and any other
    // non-lowercase-hex character) so the bundle's two
    // representations of the same hash always agree byte-for-byte.
    if hex_str.len() != 64
        || !hex_str
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::InvalidPayloadSha256Hex {
            value: hex_str.to_string(),
        });
    }
    let bytes = hex::decode(hex_str).map_err(|_| Error::InvalidPayloadSha256Hex {
        value: hex_str.to_string(),
    })?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// Blob and role bytes are borrowed, not copied: a whole-distro closure
// runs to gigabytes and owning a second copy just to sort by path would
// double peak RSS for the length of the emit.
fn collect_entries<'a>(
    closure: &'a Closure,
    snap: &'a TufSnapshot,
) -> Vec<(String, Cow<'a, [u8]>)> {
    let mut entries: Vec<(String, Cow<'a, [u8]>)> =
        Vec::with_capacity(closure.manifests.len() + closure.data_blobs.len() + 3);
    for m in &closure.manifests {
        entries.push((manifest_key(m), Cow::Owned(pkg_format::canonical_bytes(m))));
    }
    for (key, bytes) in &closure.data_blobs {
        entries.push((
            repo_layout::data_target_key_for(key),
            Cow::Borrowed(bytes.as_slice()),
        ));
    }
    entries.push((
        "metadata/targets.json".to_string(),
        Cow::Borrowed(snap.targets.as_slice()),
    ));
    entries.push((
        "metadata/snapshot.json".to_string(),
        Cow::Borrowed(snap.snapshot.as_slice()),
    ));
    entries.push((
        "metadata/timestamp.json".to_string(),
        Cow::Borrowed(snap.timestamp.as_slice()),
    ));
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

fn emit_tar_zst<W: Write>(entries: &[(String, Cow<'_, [u8]>)], out: W) -> Result<(), Error> {
    let encoder = zstd::stream::write::Encoder::new(out, 0)?;
    let mut builder = tar::Builder::new(encoder);
    for (path, bytes) in entries {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_mode(0o644);
        header.set_size(bytes.len() as u64);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_username("").ok();
        header.set_groupname("").ok();
        header.set_device_major(0).ok();
        header.set_device_minor(0).ok();
        header.set_path(path)?;
        header.set_cksum();
        builder.append(&header, &bytes[..])?;
    }
    let encoder = builder.into_inner()?;
    encoder.finish()?;
    Ok(())
}
