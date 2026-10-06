# Manual pages for the pkg client.
#
# Authored in markdown and rendered with mandown, and the rendered roff is
# committed alongside it. So building, testing and packaging need no markdown
# converter -- only whoever edits a page does.
#
# mandown takes the title and section as arguments and reads no YAML or `%`
# header, so the header is stripped and both come from the file name. The
# distribution's mandown carries rendering fixes; a stock crates.io build
# renders code spans differently and `man-check` will say so.

MD2MAN ?= mandown

MANPAGES := $(patsubst %.md,%,$(sort $(wildcard *.[157].md)))

.PHONY: man man-check man-read

md2man = awk 'NR == 1 && /^---$$/ { fm = 1; next } \
	fm { if (/^---$$/) fm = 0; next } \
	!body && /^% / { next } \
	{ body = 1; print }' $(1).md \
	| $(MD2MAN) - "$$(basename $(1) | sed 's/\.[0-9]$$//' | tr a-z A-Z)" "$$(echo $(1) | sed 's/.*\.//')"

man:
	@command -v $(MD2MAN) >/dev/null 2>&1 || { \
		echo "$(MD2MAN) not found. It is only needed to regenerate man pages;" >&2; \
		echo "the rendered pages are committed, so builds do not require it." >&2; \
		exit 1; }
	@for p in $(MANPAGES); do \
		echo "$(MD2MAN) $$p.md -> $$p"; \
		$(call md2man,$$p) > "$$p.tmp" && mv "$$p.tmp" "$$p" || { rm -f "$$p.tmp"; exit 1; }; \
	done

# Fail if the committed roff no longer matches the markdown it came from --
# the failure mode of committing generated files is forgetting to regenerate.
man-check:
	@command -v $(MD2MAN) >/dev/null 2>&1 || { echo "skipping: $(MD2MAN) not found"; exit 0; }
	@tmp=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmp"' EXIT; \
	for p in $(MANPAGES); do \
		$(call md2man,$$p) > "$$tmp/$$(basename $$p)" || exit 1; \
		diff -u "$$p" "$$tmp/$$(basename $$p)" || { \
			echo "$$p is stale; run: make man" >&2; exit 1; }; \
	done; \
	echo "man pages are in sync with their markdown"

# Read them before shipping them.
man-read:
	@for p in $(MANPAGES); do man -l $$p || exit 1; done
