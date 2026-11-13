use proptest::prelude::*;
use sbom_core::{Component, Document, Format, Generation, Subject, Tool};

fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z0-9_+.-]{1,8}",
        any::<String>(),
        Just("\"\n\0\u{e9}".to_string()),
    ]
}

fn component(n: usize) -> impl Strategy<Value = Component> {
    (
        (text(), text(), text(), any::<u32>(), text()),
        ("[0-9a-f]{64}", any::<u64>(), text(), text(), text()),
        prop::collection::vec(0..n + 2, 0..4),
        ("[0-9a-f]{0,64}", prop::option::of(text()), prop::option::of(text())),
        prop::option::of((text(), text(), "[0-9a-f]{64}", prop::option::of(text()))),
    )
        .prop_map(
            |(
                (name, subpkg, version, release, arch),
                (sha, size, license, description, homepage),
                deps,
                (signer, supplier, supplier_name),
                attestation,
            )| {
                Component {
                    name,
                    subpkg,
                    version,
                    release,
                    arch,
                    payload_sha256: sha,
                    payload_size: size,
                    license,
                    description,
                    homepage,
                    signer,
                    supplier,
                    supplier_name,
                    attestation: attestation.map(|(builder, builder_version, record_sha256, record_url)| {
                        sbom_core::Attestation { builder, builder_version, record_sha256, record_url }
                    }),
                    depends_on: deps,
                }
            },
        )
}

fn document() -> impl Strategy<Value = Document> {
    (1usize..6)
        .prop_flat_map(|n| {
            (
                prop::collection::vec(component(n), n),
                text(),
                any::<i64>(),
                text(),
                any::<bool>(),
                any::<Option<u64>>(),
                (prop::option::of(text()), prop::option::of(text()), prop::option::of(text())),
            )
        })
        .prop_map(|(components, name, created, kind, installed, version, (title, release, supplier))| Document {
            subject: if installed { Subject::InstalledSystem } else { Subject::Composition { kind } },
            name,
            created,
            tool: Tool { name: "pkg".into(), version: "0".into() },
            generation: Generation::FromManifests,
            version,
            author: None,
            title,
            release,
            supplier,
            components,
        })
}

proptest! {
    #[test]
    fn any_document_renders_valid_json_in_both_formats(doc in document()) {
        for format in [Format::Spdx, Format::CycloneDx] {
            let v: serde_json::Value = serde_json::from_str(&format.render(&doc)).unwrap();
            prop_assert!(v.is_object());
        }
    }

    #[test]
    fn canonical_bytes_do_not_depend_on_collection_order(doc in document(), seed in any::<u64>()) {
        let mut base = doc;
        base.canonicalize();
        let n = base.components.len();
        let mut perm: Vec<usize> = (0..n).collect();
        let mut s = seed;
        for i in (1..n).rev() {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            perm.swap(i, (s >> 33) as usize % (i + 1));
        }
        let mut pos = vec![0; n];
        for (new, &old) in perm.iter().enumerate() {
            pos[old] = new;
        }
        let mut shuffled = base.clone();
        shuffled.components = perm
            .iter()
            .map(|&old| {
                let mut c = base.components[old].clone();
                c.depends_on = c.depends_on.iter().map(|&e| pos[e]).collect();
                c
            })
            .collect();
        shuffled.canonicalize();
        for format in [Format::Spdx, Format::CycloneDx] {
            prop_assert_eq!(format.render(&shuffled), format.render(&base));
        }
    }
}
