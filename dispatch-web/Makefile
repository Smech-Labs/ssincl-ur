# dispatch-web frontend assets.
#
# bundle.js / style.css / index.html are hand-rolled and committed as-is.
# editor.js is the one bundled asset: built from editor/ (CodeMirror 6 via
# esbuild). The built static/editor.js is committed so a plain `cargo build`
# stays toolchain-free; rerun `make editor` after touching editor/src.

.PHONY: editor editor-install editor-typecheck editor-clean

editor: editor-install
	cd editor && npm run build

editor-install:
	cd editor && npm install --no-audit --no-fund

editor-typecheck: editor-install
	cd editor && npm run typecheck

editor-clean:
	rm -rf editor/node_modules
