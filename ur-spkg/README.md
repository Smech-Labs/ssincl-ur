# Ur → SSINCL package adapter

`smech-ur-spkg` is a local export library in the secondary SSINCL fork, not a live publishing client. The Ur Project by Auke Kok and contributors supplies the `pkg-meta`, payload, and build-signature implementations; they are reused without changing their wire format. This adapter is GPL-3.0-or-later. The separate Smech Labs `spkg` crate implements the MIT-licensed `.spkg` v1 codec.

`export` takes signed manifest/payload pairs for one Ur source-package build, an explicitly trusted Ur public key, an SSINCL signing key, the target triple, the input hash from the build record, and a new local output path. It verifies Ur signatures and payloads, preserves declared file owners and modes, and splits the native per-package license tree from `data` (or `rustlib`) into `<name>:license` under `usr/share/package-licenses/<name>/`. Each other subpackage requires that exact license version and release. The data subpackage keeps its ordinary files and its coordinate even if it only carried licenses before the split. The signed set is verified by the v1 reader before making it visible, and an existing output directory is never overwritten.

This slice only maps package-coordinate dependencies with a single simple version constraint. It rejects unmapped namespaces such as `soname`, versioned ABI attributes, native declarative drops, and subpackage names not expressible by the current v1 codec. It does not prove signed pairs were emitted by the same Ur job; its caller must supply the complete set and input hash from that job's trusted provenance. It does not implement the worker hook, resolve external capabilities, write TUF channel metadata, promote releases, or install via the `spk` client.

For an offline test with the neighboring `spkg` checkout available:

    cargo test --offline --locked --manifest-path ur-spkg/Cargo.toml

Tests generate native Ur-format fixture manifests and payloads using the Ur crates, sign them with ephemeral keys, export and verify the signed v1 set, and extract it into a disposable directory via the v1 codec. This is not a real SmechPorts recipe build, a channel promotion, or an `spk install` test.
