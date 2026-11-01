# opinion-llm

**Layer:** Autobuilder (shared library)
**Status:** MVP; API not stable.

## Purpose

The one model call behind the advisory opinion workers,
`license-opinion` and `cve-identity-opinion`. Each worker builds a
system prompt, a JSON schema and a batch prompt; this crate runs a
model over them and hands back the model's name and the JSON object it
answered with. Neither the workers nor anything else in the workspace
spawns a model directly.

The model is whatever the operator runs. The crate knows two ways to
reach it:

- **`exec`**: any command that reads a prompt on stdin and writes the
  model's answer on stdout -- `llm`, `ollama run`, `aichat`, a script
  in front of an OpenAI-compatible endpoint, or an agent CLI in its
  one-shot mode. The command is the operator's choice; nothing in the
  workspace assumes a vendor.
- **`claude`**: the Claude Code CLI, using its schema enforcement and
  JSON envelope (`claude -p --output-format json --json-schema`).

## The call is tool-less

The prompts carry text from untrusted sources: license snippets out of
upstream tarballs, CVE records and recipe URLs. The only containment
for a prompt injected there is that the model can do nothing but
answer. So the call:

- has no tools, no MCP servers and no session to resume;
- starts in an empty temporary directory, so no project instructions
  (`AGENTS.md` or any harness's equivalent) are loaded;
- gets the prompt on stdin, never on an argv a process listing shows.

With `claude` the crate enforces this through flags. With `exec` it
cannot: the operator's command must be a plain completion (`llm`,
`ollama run`) or an agent CLI with its tools and MCP servers turned
off. Pointing `exec` at an agent with tools enabled breaks the threat
model ([`docs/design/threat-model.md`](../design/threat-model.md), B11).

## Configuration

Each worker takes the same three options, with environment fallbacks
so a systemd unit sets them once in an `EnvironmentFile=`:

| Option | Environment | Default | Meaning |
|---|---|---|---|
| `--llm exec\|claude` | `UR_LLM` | `claude` | the backend |
| `--llm-cmd CMD` | `UR_LLM_CMD` | `claude` | the command, split on whitespace; `{model}` in it is replaced by the model |
| `--model M` | `UR_LLM_MODEL` | none | the model to ask for |

A command that needs a quoted argument goes in a wrapper script.

## exec protocol

stdin carries, in order: the system prompt; an instruction to reply
with one JSON object and nothing else, with the schema; then the batch
prompt. The command exits 0 and prints the answer. The crate takes the
answer as the whole of stdout when it parses as a JSON object,
otherwise the last fenced ```` ```json ```` block, otherwise the span
from the first `{` to the last `}`. A command exiting non-zero, a
reply with no JSON object, or a run past the timeout is an error.

The schema is not enforced by the model here, so the workers check
every field of every answer themselves and drop what does not fit;
they already did, for both backends.

The model credited in an opinion's provenance is `--model` when given,
else the command line itself. With `claude` it is the model that wrote
most of the output, read from the envelope's `modelUsage`.

## Public API surface

```rust
pub enum Backend { Exec, Claude }

pub struct Llm {
    pub backend: Backend,
    pub cmd: Option<String>, // None: `claude` for Claude, an error for Exec
    pub model: Option<String>,
    pub timeout: Duration,
}

pub struct Reply {
    pub model: String,       // who answered, for provenance
    pub output: Value,       // the JSON object the schema describes
    pub cost_usd: Option<f64>,
}

impl Llm {
    pub fn from_env(timeout: Duration) -> Result<Llm, String>;
    /// Consume one `--llm`/`--llm-cmd`/`--model` option; false when the
    /// flag is not one of them.
    pub fn take_flag(&mut self, flag: &str, value: impl FnOnce() -> Result<String, String>)
        -> Result<bool, String>;
    pub fn ask(&self, system: &str, schema: &str, prompt: &str) -> Result<Reply, String>;
}
```

## Position in architecture

- **Depends on:** `serde_json`.
- **Depended on by:** `license-mcp` (`license-opinion`), `cve-mcp`
  (`cve-identity-opinion`).

## Out of scope

- Servers calling a model. The opinion workers are operator-side
  clients that file through Submitter-gated routes; the APIs and MCP
  servers never do inference.
- Agents with tools. Interactive agent work goes through the MCP
  servers from whatever harness the operator runs; this crate is only
  the tool-less batch call.
- Retries, rate limits and spend accounting. The workers' timers bound
  how often they run; `cost_usd` is reported where a backend gives it.
