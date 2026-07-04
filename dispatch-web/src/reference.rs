//! In-app reference library: the authoritative recipe-author design docs,
//! embedded verbatim and served to the SPA as a small JSON index.
//!
//! The markdown source of truth lives under `docs/design/`; `include_str!`
//! bakes the current file contents into the binary at compile time, so the
//! served text can never drift from the tree (no generated asset, no
//! regenerate step). Renaming one of these docs is a loud compile error
//! pointing here -- fix the path and move on. The SPA renders the markdown
//! client-side (see `viewReference` in bundle.js); this module only chooses
//! which docs are in scope and in what order.

struct Doc {
    slug: &'static str,
    title: &'static str,
    markdown: &'static str,
}

// Curated for recipe authoring and driving the pipeline. Order is the
// sidebar order: format first, then the two hardest-to-reason-about knobs
// (dependency kinds, probes), then the surrounding model.
const DOCS: &[Doc] = &[
    Doc {
        slug: "recipes",
        title: "Recipe format",
        markdown: include_str!("../../docs/design/recipes.md"),
    },
    Doc {
        slug: "dependency-kinds",
        title: "Dependency kinds",
        markdown: include_str!("../../docs/design/dependency-kinds.md"),
    },
    Doc {
        slug: "probe-config",
        title: "Probe configuration",
        markdown: include_str!("../../docs/design/probe-config.md"),
    },
    Doc {
        slug: "buildroot",
        title: "Buildroot floor",
        markdown: include_str!("../../docs/design/buildroot.md"),
    },
    Doc {
        slug: "naming",
        title: "Naming and subpackages",
        markdown: include_str!("../../docs/design/naming.md"),
    },
    Doc {
        slug: "closure-resolution",
        title: "Closure resolution",
        markdown: include_str!("../../docs/design/closure-resolution.md"),
    },
    Doc {
        slug: "trust",
        title: "Trust and signatures",
        markdown: include_str!("../../docs/design/trust.md"),
    },
];

pub fn index_json() -> serde_json::Value {
    serde_json::json!({
        "docs": DOCS
            .iter()
            .map(|d| serde_json::json!({
                "slug": d.slug,
                "title": d.title,
                "markdown": d.markdown,
            }))
            .collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_doc_has_content_and_unique_slug() {
        let mut seen = std::collections::BTreeSet::new();
        for d in DOCS {
            assert!(!d.title.is_empty(), "doc {} has empty title", d.slug);
            assert!(
                d.markdown.trim().len() > 32,
                "doc {} embedded empty/tiny; bad include path?",
                d.slug
            );
            assert!(seen.insert(d.slug), "duplicate slug {}", d.slug);
        }
        assert!(!DOCS.is_empty());
    }

    #[test]
    fn index_json_shape() {
        let v = index_json();
        let docs = v["docs"].as_array().expect("docs array");
        assert_eq!(docs.len(), DOCS.len());
        assert!(docs[0]["slug"].is_string());
        assert!(docs[0]["markdown"].is_string());
    }
}
