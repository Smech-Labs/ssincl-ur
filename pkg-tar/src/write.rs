use std::borrow::Cow;
use std::io::Write;

use tar::{EntryType, Header};

use crate::bundle::{Closure, Sha256, TufSnapshot};
use crate::common::{check_payload, manifest_key, sha256_of, validate_snapshot};
use crate::error::Error;

/// Validate `closure` and `tuf_snapshot` in full, then write a
/// reproducible `.pkgtar` (sorted entries, zeroed metadata, the tar wrapped
/// in a zstd frame) to `out`; on error nothing has been written.
pub fn write_bundle<W: Write>(
    closure: &Closure,
    tuf_snapshot: &TufSnapshot,
    out: W,
) -> Result<(), Error> {
    validate_closure(closure)?;
    validate_snapshot(tuf_snapshot)?;

    let entries = collect_entries(closure, tuf_snapshot)?;
    emit_tar_zst(&entries, out)
}

fn validate_closure(closure: &Closure) -> Result<(), Error> {
    use std::collections::HashSet;
    let mut referenced: HashSet<Sha256> = HashSet::new();
    for m in &closure.manifests {
        let key = decode_payload_sha256(&m.payload.sha256)?;
        check_payload(m, &key, &closure.data_blobs)?;
        referenced.insert(key);
    }
    for (key, bytes) in &closure.data_blobs {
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
    // Lowercase only: the manifest is written verbatim and must match
    // its blob's data/ path byte-for-byte.
    if !repo_layout::is_valid_sha256_hex(hex_str) {
        return Err(Error::InvalidPayloadSha256Hex {
            value: hex_str.to_string(),
        });
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut out).expect("validated lowercase hex");
    Ok(out)
}

type Entries<'a> = Vec<(String, Cow<'a, [u8]>)>;

// Borrowed so sorting a gigabyte closure does not copy its blobs.
fn collect_entries<'a>(
    closure: &'a Closure,
    snap: &'a TufSnapshot,
) -> Result<Entries<'a>, Error> {
    let mut entries: Entries<'a> =
        Vec::with_capacity(closure.manifests.len() + closure.data_blobs.len() + 3);
    for m in &closure.manifests {
        entries.push((manifest_key(m)?, Cow::Owned(pkg_format::canonical_bytes(m))));
    }
    for (key, bytes) in &closure.data_blobs {
        entries.push((
            repo_layout::data_target_key_for(key),
            Cow::Borrowed(bytes.as_slice()),
        ));
    }
    for (path, bytes) in snap.entries() {
        entries.push((path.to_string(), Cow::Borrowed(bytes)));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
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
        // append_data, not append: it emits a GNU long-name entry for
        // paths over the 100-byte header field.
        builder.append_data(&mut header, path, &bytes[..])?;
    }
    let encoder = builder.into_inner()?;
    encoder.finish()?.flush()?;
    Ok(())
}
