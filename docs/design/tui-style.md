# Terminal UI style

Every urlinux console tool draws the same way, so an operator who has used
one can read the others at a glance. Three tools share the style today:

| Tool          | Repository   | Copy of the style module        |
|---------------|--------------|---------------------------------|
| dispatch-tui  | ur-project   | `dispatch-tui/src/style.rs` -- **master** |
| live-install  | live-install | `src/tui/style.rs`              |
| ur-test-tui   | ur-test      | `ur-test-tui/src/style.rs`      |

## The master copy lives in dispatch-tui

`dispatch-tui/src/style.rs` is the master copy. The other two are copies,
not forks: each is the master, less the helpers that tool never draws with
(and their tests), under a header that says so. A style change is made in
dispatch-tui first, with its tests, and then copied into each of the other
repositories, trimmed the same way again, in commits that say which master
commit they sync to. A copy that needs a helper it left out takes it back
from the master unchanged.

Today live-install carries the whole master, and ur-test-tui leaves out
`REVERSE`, `ON_DANGER`, `button`, `opt_cell`, `flag_cell` and `bar`.

The file is copied rather than shared as a crate on purpose.
live-install and ur-test are separate repositories, rust_plan refuses git
dependencies, and a published crate would add a release and packaging cycle
to every change of colour. The module uses only std, so copying it costs
nothing.

To check that the copies are in sync, from a checkout of all three: the
first must print nothing, the second only the header and the left-out items.

```
cmp ur-project/dispatch-tui/src/style.rs live-install/src/tui/style.rs
diff ur-project/dispatch-tui/src/style.rs ur-test/ur-test-tui/src/style.rs
```

Only the style is shared. Raw mode, key decoding and frame pacing stay in
each tool because they really do differ. dispatch-tui keeps ISIG so Ctrl-C
always kills it. live-install turns ISIG off so an install can refuse Ctrl-C,
and paces its frames for a 115200-baud serial line. ur-test-tui drives the
terminal through `stty`.

## The rules

- **Bands, not borders.** A block is delimited by a full-width band of
  background colour (`section`, `fill`). No box-drawing characters: output
  is ASCII only.
- **Four fills and nothing else.**
  - `ON_BAR` (grey): a block boundary, an inactive tab or step, an unfocused
    button.
  - `ON_SEL` (blue): where you are, meaning the active tab or step, the
    selected row and the focused button.
  - `ON_WARN` (yellow): a decision waiting on you, such as the heading of a
    confirm block.
  - `ON_DANGER` (red): armed to do something irreversible, such as a
    focused button that erases a disk or an armed override.
- **The table palette** is used the same way in every column of every tool.
  Grey means absent or not applicable. Green means healthy. Yellow means it
  wants a decision. Red means broken. Plain text is data with no health
  meaning. Dim text is labels and table headings.
- **Layout, top to bottom:**
  1. A title line: the tool's name in bold on the left, and one grey fact
     about its target on the right.
  2. A blank line.
  3. A strip of chips for the tabs or wizard steps, if the tool has any.
  4. A blank line.
  5. The sections.
  6. The keybar.
  7. A wrapped status line.
- **Margin.** Unpainted content is indented two columns (`MARGIN`) so it
  lines up under the bands.
- **Keys are keycaps.** `keybar` draws each binding as a light cap followed
  by its action in cyan. It wraps rather than clips, so the key that quits
  is never lost.
- **Status lines wrap rather than being cut off.** A refusal names the
  remedy, and truncation would cut off the half that says what to do.
- **Survive a terminal with no colour.** Serial consoles and dumb VTs
  exist, and live-install runs on them. The selected row carries `>` in its
  margin, and a focused button reads `> label <`. Colour is the second
  signal, not the only one.
- **Pad before colouring.** A table cell is truncated (marked `~`), padded,
  and only then coloured. A selected row is a single band, so its cells are
  drawn plain.
