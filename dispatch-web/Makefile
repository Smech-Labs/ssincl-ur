# dispatch-web frontend assets.
#
# bundle.js / style.css / index.html are hand-rolled and committed as-is.
# editor.js is the one bundled asset: built from editor/ (CodeMirror 6 via
# esbuild). The built static/editor.js is committed so a plain `cargo build`
# stays toolchain-free; rerun `make editor` after touching editor/src.
#
# contrib/recipe-schema.json is the editor glossary's source: the recipe.toml JSON
# Schema derived from autobuilder-core's parser structs. Committed like
# editor.js; rerun `make schema` after touching the recipe.toml shape (a
# stale asset fails the schema drift test).

.PHONY: editor editor-install editor-typecheck editor-clean schema check

schema:
	cargo run -p dispatch-web --example gen_schema

editor: editor-install
	cd editor && npm run build

editor-install:
	cd editor && npm install --no-audit --no-fund

editor-typecheck: editor-install
	cd editor && npm run typecheck

editor-clean:
	rm -rf editor/node_modules

# The bundle's syntax and security invariants, and every route rendered in
# node against recorded responses (tests/js/smoke.mjs), as
# tests/bundle_lint.rs also holds them in `cargo test`: a syntax error in
# bundle.js ships as a blank page.
check:
	node --check static/bundle.js
	cargo test -p dispatch-web --test bundle_lint
