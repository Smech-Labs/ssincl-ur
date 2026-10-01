//! Per-file scan ladder.
//!
//! Per `docs/components/license-mcp.md` each file goes through:
//!
//!   1. SPDX-License-Identifier tag short-circuit (tier 1)
//!   2. askalono against the builtin SPDX template store (tier 2)
//!   3. askalono against the license-mcp curated custom store
//!      (tier 3)
//!   4. residue: file is added to `unknowns` with a stable id so
//!      the agent can resolve it via `resolve_unknown` (tier 4
//!      lives in the MCP layer; this module produces the
//!      unknown rows).
//!
//! [`scan_submissions`] applies the ladder to a batch of
//! submissions and returns a [`ScanReport`]. Public so the MCP
//! tool layer can call it (and tests can drive it without going
//! through MCP).

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::TemplateStore;
use crate::spdx_tag::{SpdxTagOutcome, detect_spdx_tag};
use crate::store_match::{PreparedText, StoreMatchOutcome, match_store_prepared};

/// One file the caller wants scanned.
///
/// `label` is the file's relative path inside the unpacked
/// tarball (or whatever identifier the caller wants to use to
/// look the file up later). It is keyed into the per-file report
/// verbatim and into any unknowns emitted from this file.
#[derive(Debug, Clone)]
pub struct Submission<'a> {
    pub label: &'a str,
    pub bytes: &'a [u8],
}

/// The detection source for a per-file verdict. Useful for
/// reporting (which tier produced this answer?) and for the
/// curation UI (a SpdxTag verdict is upstream-authoritative;
/// an AskalonoBuiltin one is from the bundled SPDX corpus; an
/// AskalonoCustom one came from license-mcp's own curated
/// patterns).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionSource {
    SpdxTag,
    SpdxTagConflict,
    /// Deterministic GNU notice grammar (tier 1.5): the standard
    /// header notice names family, version, and later-clause in
    /// fixed phrasing -- parsed, not fuzzy-matched.
    GnuNotice,
    /// The builtin store matched the file's leading comment block, not
    /// the whole file (tier 2.5): a full license text in a source
    /// header, diluted below the threshold by the code after it.
    AskalonoHeader,
    /// A verbatim steward-published short-form notice (MPL Exhibit
    /// A, the Apache appendix, the LLVM header, ...), matched as
    /// exact normalized text -- see notice.rs.
    StandardNotice,
    /// The license a package manifest declares (Cargo.toml,
    /// package.json, pyproject.toml): an SPDX expression by that
    /// ecosystem's own spec, trusted like an SPDX tag.
    Manifest,
    AskalonoBuiltin,
    AskalonoCustom,
    /// Containment scan: the file is a concatenation (custom
    /// notice + one or more full license texts appended) that
    /// defeats whole-text matching; askalono's Elimination
    /// strategy identified the contained bodies individually.
    AskalonoContained,
    LowConfidence,
    NoMatch,
    /// The would-be unknown's snippet is on the curator's
    /// "no license" suppression list (migration 0007). Emits no
    /// unknown and contributes no SPDX to the aggregate -- the
    /// file carries no license, so the package expression never
    /// sees a NONE / NOASSERTION on its account.
    Excluded,
}

impl DetectionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            DetectionSource::SpdxTag => "spdx_tag",
            DetectionSource::SpdxTagConflict => "spdx_tag_conflict",
            DetectionSource::GnuNotice => "gnu_notice",
            DetectionSource::AskalonoHeader => "askalono_header",
            DetectionSource::StandardNotice => "standard_notice",
            DetectionSource::Manifest => "manifest",
            DetectionSource::AskalonoBuiltin => "askalono_builtin",
            DetectionSource::AskalonoCustom => "askalono_custom",
            DetectionSource::AskalonoContained => "askalono_contained",
            DetectionSource::LowConfidence => "low_confidence",
            DetectionSource::NoMatch => "no_match",
            DetectionSource::Excluded => "excluded",
        }
    }
}

/// Per-file outcome for one submission. Contributes to the
/// `per_file` array in [`ScanReport`].
#[derive(Debug, Clone, Serialize)]
pub struct PerFile {
    pub label: String,
    /// Which tier produced the verdict (or NoMatch when nothing
    /// did).
    pub source: DetectionSource,
    /// The detected SPDX expression(s). One element in the
    /// common case; multiple when [`DetectionSource::SpdxTagConflict`]
    /// surfaces a file with inconsistent in-file SPDX tags.
    /// Empty when source == NoMatch or LowConfidence (the
    /// LowConfidence verdict puts its data in `low_confidence`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spdx: Vec<String>,
    /// Score from askalono when applicable. Always None for
    /// SpdxTag-tier verdicts (there is no score; the tag IS the
    /// answer) and for NoMatch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f32>,
    /// Set when source == LowConfidence: the candidate match
    /// that scored between LOW and HIGH thresholds. Surfaced so
    /// the curation UI can prompt for review.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub low_confidence: Option<LowConfidenceHit>,
    /// For tier-2 / tier-3 matches, the askalono template
    /// "name" that produced the match. For tier 2 this is the
    /// SPDX identifier (same as `spdx[0]`); for tier 3 this is
    /// the corpus row's pattern_id (caller uses this to bump
    /// hit_count via the journal). None for non-askalono
    /// verdicts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LowConfidenceHit {
    pub spdx: String,
    pub score: f32,
}

/// A submission that fell through every detection tier. Carries
/// a stable id (a ULID minted at unknown-creation time) so the
/// agent can call `resolve_unknown` with it later. The `snippet`
/// is the first ~500 bytes of the file's UTF-8 decoding (lossy
/// at byte-512 boundary), or empty for files that aren't valid
/// UTF-8.
///
/// In slice 5a unknowns are returned but NOT persisted to the
/// journal -- the id is stable for the duration of the scan
/// response only. Slice 5b lands a `scans` + `unknowns` table
/// and stable-across-server-restart ids.
#[derive(Debug, Clone, Serialize)]
pub struct Unknown {
    pub id: String,
    pub label: String,
    pub snippet: String,
    /// Present when this item is a low-confidence askalono match
    /// (above the unknown floor, below `HIGH_CONFIDENCE`) rather
    /// than true residue. Carries the SPDX the match suggested so
    /// the agent can confirm it as-is or correct it via
    /// `resolve_unknown`. `None` for residue (the agent must
    /// determine the SPDX from the snippet).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_spdx: Option<String>,
    /// The suggestion's askalono score; `None` for residue.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_score: Option<f32>,
}

/// Counts a [`ScanReport`] consumer can render without walking
/// the per-file array.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ScanStats {
    pub submitted: usize,
    pub spdx_tag: usize,
    pub spdx_tag_conflict: usize,
    #[serde(default)]
    pub gnu_notice: usize,
    #[serde(default)]
    pub askalono_header: usize,
    #[serde(default)]
    pub standard_notice: usize,
    #[serde(default)]
    pub manifest: usize,
    pub askalono_builtin: usize,
    pub askalono_custom: usize,
    #[serde(default)]
    pub askalono_contained: usize,
    pub low_confidence: usize,
    pub unknowns: usize,
    /// Files whose would-be-unknown snippet was suppressed by the
    /// curator's "no license" list (migration 0007).
    #[serde(default)]
    pub excluded: usize,
}

impl ScanStats {
    /// Files the ladder gave a verdict for: every tier that produced
    /// an SPDX. Low-confidence, residue and curator exclusions are
    /// not matches. Both scan surfaces write this into the `scans`
    /// row's `matched_count`, so the set of counted tiers is defined
    /// here once rather than restated per surface.
    pub fn matched(&self) -> usize {
        self.spdx_tag
            + self.spdx_tag_conflict
            + self.gnu_notice
            + self.standard_notice
            + self.askalono_header
            + self.manifest
            + self.askalono_builtin
            + self.askalono_custom
            + self.askalono_contained
    }
}

/// Output of [`scan_submissions`]: per-file verdicts, the
/// unknowns that need resolution, and a stats summary.
#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub per_file: Vec<PerFile>,
    pub unknowns: Vec<Unknown>,
    pub stats: ScanStats,
}

/// Maximum bytes per file. License text never approaches this;
/// callers submitting larger files get a per-submission tool
/// error (handled at the MCP layer) so license-mcp does not
/// silently consume megabytes of binary payload.
pub const MAX_FILE_BYTES: usize = 1 << 20; // 1 MiB

/// Maximum snippet length surfaced to the agent when a file
/// becomes an Unknown. Bytes past this are clipped; UTF-8 chars
/// straddling the boundary are truncated cleanly.
// Backstop ceiling on a captured snippet. With comment-aware capture
// (`header_snippet`) this is the cap for files that open with no comment
// header (plain LICENSE / COPYING / data) or whose header runs longer
// than this; commented source is trimmed to its header well under it.
// 8 KiB, not 4: ltmain.sh-class files front-load that much
// description boilerplate before the license block, and a snippet
// cut mid-exception is unreviewable AND a wrong matcher (it claims
// the WITH rider while carrying none of its text). Persistence
// triage keeps only license-shaped unknowns, so the larger cap
// stays cheap.
const UNKNOWN_SNIPPET_BYTES: usize = 8192;

/// Decode a wire-form submissions array (`[{label, bytes_base64}]`)
/// into owned `(label, bytes)` pairs, enforcing [`MAX_FILE_BYTES`]
/// per file. Shared by the MCP `scan` tool and the HTTP
/// scan-session chunks so both surfaces enforce the same shape and
/// limits.
pub fn decode_submissions(
    subs_array: &[serde_json::Value],
) -> Result<Vec<(String, Vec<u8>)>, String> {
    use base64::Engine as _;
    let mut decoded: Vec<(String, Vec<u8>)> = Vec::with_capacity(subs_array.len());
    for (i, item) in subs_array.iter().enumerate() {
        let label = item
            .get("label")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("submission[{i}] missing string \"label\""))?;
        let b64 = item
            .get("bytes_base64")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                format!("submission[{i}] ({label:?}) missing string \"bytes_base64\"")
            })?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| {
                format!("submission[{i}] ({label:?}) bytes_base64 not valid standard base64: {e}")
            })?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(format!(
                "submission[{i}] ({label:?}) is {bytes_len} bytes; max per-file is {max} (license text never approaches this)",
                bytes_len = bytes.len(),
                max = MAX_FILE_BYTES,
            ));
        }
        decoded.push((label.to_string(), bytes));
    }
    Ok(decoded)
}

/// Merge `chunk` into `into`: append per-file rows + unknowns and
/// sum the stats counters. Used by the HTTP scan-session surface,
/// which scans chunk-by-chunk and aggregates once at finish.
pub fn merge_reports(into: &mut ScanReport, chunk: ScanReport) {
    into.per_file.extend(chunk.per_file);
    into.unknowns.extend(chunk.unknowns);
    into.stats.submitted += chunk.stats.submitted;
    into.stats.spdx_tag += chunk.stats.spdx_tag;
    into.stats.spdx_tag_conflict += chunk.stats.spdx_tag_conflict;
    into.stats.gnu_notice += chunk.stats.gnu_notice;
    into.stats.standard_notice += chunk.stats.standard_notice;
    into.stats.askalono_header += chunk.stats.askalono_header;
    into.stats.manifest += chunk.stats.manifest;
    into.stats.askalono_builtin += chunk.stats.askalono_builtin;
    into.stats.askalono_custom += chunk.stats.askalono_custom;
    into.stats.askalono_contained += chunk.stats.askalono_contained;
    into.stats.low_confidence += chunk.stats.low_confidence;
    into.stats.unknowns += chunk.stats.unknowns;
    into.stats.excluded += chunk.stats.excluded;
}

/// Worker-thread cap for the per-chunk scan. The per-file ladder is
/// pure over shared read-only stores, so files in a chunk scan
/// concurrently; results merge in submission order (determinism).
/// Capped so a scan never starves the co-hosted build farm.
const SCAN_WORKERS_MAX: usize = 8;

/// Apply the full per-file detection ladder to every
/// submission. Returns a [`ScanReport`].
///
/// `builtin_store` is the bundled SPDX templates (tier 2);
/// `custom_store` is license-mcp's curated header-snippet
/// corpus (tier 3), typically materialized from the journal.
/// Either may be empty -- empty stores simply produce zero
/// matches at their tier and the ladder falls through.
///
/// `custom_spdx_by_template` maps each custom-store template
/// name (which the journal layer sets to the corpus row's
/// pattern_id string) to the SPDX expression that pattern
/// represents. Used to translate a tier-3 match's askalono
/// name (= pattern_id) into the SPDX value the agent / caller
/// actually wants in the report. Pass an empty map when the
/// custom store is empty; missing entries fall back to using
/// the template name verbatim, which keeps the function usable
/// in standalone tests.
pub fn scan_submissions(
    submissions: &[Submission<'_>],
    builtin_store: &TemplateStore,
    custom_store: &TemplateStore,
    custom_spdx_by_template: &HashMap<String, String>,
    excluded: &HashSet<String>,
) -> ScanReport {
    let workers = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(1)
        .min(SCAN_WORKERS_MAX)
        .min(submissions.len().max(1));

    let results: Vec<(PerFile, Option<Unknown>)> = if workers <= 1 {
        submissions
            .iter()
            .map(|sub| scan_one(sub, builtin_store, custom_store, custom_spdx_by_template, excluded))
            .collect()
    } else {
        // Contiguous slices, one thread each; concatenating the
        // slice results preserves submission order exactly.
        let per_thread = submissions.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let handles: Vec<_> = submissions
                .chunks(per_thread)
                .map(|slice| {
                    scope.spawn(move || {
                        slice
                            .iter()
                            .map(|sub| {
                                scan_one(
                                    sub,
                                    builtin_store,
                                    custom_store,
                                    custom_spdx_by_template,
                                    excluded,
                                )
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().expect("scan worker panicked"))
                .collect()
        })
    };

    let mut per_file = Vec::with_capacity(submissions.len());
    let mut unknowns = Vec::new();
    let mut stats = ScanStats {
        submitted: submissions.len(),
        ..ScanStats::default()
    };
    for (entry, maybe_unknown) in results {
        match entry.source {
            DetectionSource::SpdxTag => stats.spdx_tag += 1,
            DetectionSource::SpdxTagConflict => stats.spdx_tag_conflict += 1,
            DetectionSource::GnuNotice => stats.gnu_notice += 1,
            DetectionSource::StandardNotice => stats.standard_notice += 1,
            DetectionSource::AskalonoHeader => stats.askalono_header += 1,
            DetectionSource::Manifest => stats.manifest += 1,
            DetectionSource::AskalonoBuiltin => stats.askalono_builtin += 1,
            DetectionSource::AskalonoCustom => stats.askalono_custom += 1,
            DetectionSource::AskalonoContained => stats.askalono_contained += 1,
            DetectionSource::LowConfidence => stats.low_confidence += 1,
            DetectionSource::NoMatch => stats.unknowns += 1,
            DetectionSource::Excluded => stats.excluded += 1,
        }
        per_file.push(entry);
        if let Some(u) = maybe_unknown {
            unknowns.push(u);
        }
    }

    ScanReport {
        per_file,
        unknowns,
        stats,
    }
}

/// Run one file through the ladder, then apply the curator's
/// "no license" suppression: if the ladder would have emitted an
/// unknown whose snippet is on the excluded set, reclassify the
/// file as [`DetectionSource::Excluded`] and drop the unknown so
/// that exact snippet never resurfaces. A real match (any tier
/// above the unknown floor) is never suppressed -- only would-be
/// unknowns are checked.
fn scan_one(
    sub: &Submission<'_>,
    builtin: &TemplateStore,
    custom: &TemplateStore,
    custom_spdx_by_template: &HashMap<String, String>,
    excluded: &HashSet<String>,
) -> (PerFile, Option<Unknown>) {
    let (pf, unknown) = scan_one_inner(sub, builtin, custom, custom_spdx_by_template);
    if let Some(u) = &unknown {
        if !excluded.is_empty() && excluded.contains(&u.snippet) {
            return (
                PerFile {
                    label: sub.label.to_string(),
                    source: DetectionSource::Excluded,
                    spdx: Vec::new(),
                    score: None,
                    low_confidence: None,
                    template_name: None,
                },
                None,
            );
        }
    }
    (pf, unknown)
}

/// A file tokenized once for the whole askalono ladder. The askalono
/// tiers (2, 3, and containment) share this single tokenization instead
/// of re-tokenizing the same bytes per tier -- the tokenization is
/// store-independent and is the dominant per-file cost. `None` is
/// non-UTF-8 input, for which every askalono tier abstains.
struct LadderInput(Option<PreparedText>);

impl LadderInput {
    fn new(bytes: &[u8]) -> LadderInput {
        LadderInput(PreparedText::from_bytes(bytes))
    }

    fn match_against(&self, store: &TemplateStore) -> StoreMatchOutcome {
        match &self.0 {
            Some(prepared) => match_store_prepared(prepared, store),
            None => StoreMatchOutcome::None,
        }
    }

    fn contained(&self, store: &TemplateStore, confidence: f32) -> Vec<(String, f32)> {
        match &self.0 {
            Some(prepared) => autobuilder_license::scan_contained_prepared(store, prepared, confidence),
            None => Vec::new(),
        }
    }

    fn contained_topdown(&self, store: &TemplateStore, confidence: f32) -> Vec<(String, f32)> {
        match &self.0 {
            Some(prepared) => {
                autobuilder_license::scan_contained_topdown_prepared(store, prepared, confidence)
            }
            None => Vec::new(),
        }
    }
}

/// Run one file through the detection ladder. Returns the
/// per-file row plus an optional Unknown when the ladder produced
/// a low-confidence match or NoMatch residue.
fn scan_one_inner(
    sub: &Submission<'_>,
    builtin: &TemplateStore,
    custom: &TemplateStore,
    custom_spdx_by_template: &HashMap<String, String>,
) -> (PerFile, Option<Unknown>) {
    // Tier 1: SPDX tag short-circuit.
    match detect_spdx_tag(sub.bytes) {
        SpdxTagOutcome::Found(spdx) => {
            return (
                PerFile {
                    label: sub.label.to_string(),
                    source: DetectionSource::SpdxTag,
                    spdx: vec![spdx],
                    score: None,
                    low_confidence: None,
                    template_name: None,
                },
                None,
            );
        }
        SpdxTagOutcome::Conflict(spdx_list) => {
            return (
                PerFile {
                    label: sub.label.to_string(),
                    source: DetectionSource::SpdxTagConflict,
                    spdx: spdx_list,
                    score: None,
                    low_confidence: None,
                    template_name: None,
                },
                None,
            );
        }
        SpdxTagOutcome::None => {}
    }

    // Tier 1 (manifests): a declared `license = "..."` in Cargo.toml,
    // package.json or pyproject.toml is an SPDX expression by spec.
    if let Some(spdx) = crate::manifest::detect_manifest_license(sub.label, sub.bytes) {
        return (exact_verdict(sub, DetectionSource::Manifest, spdx), None);
    }

    // Tier 1.5: short-form notices. "under the terms of the GNU
    // Lesser General Public License ... either version 3 ... any
    // later version", or MPL-2.0's Exhibit A, is a parse, not a
    // similarity problem -- fuzzy-matching a 3-line header in a
    // source file against a 600-line body lands in the
    // low-confidence band and burns review time on text read
    // exactly here. Abstains on exception riders and ambiguity (see
    // notice.rs and gnu_notice.rs).
    let notice = crate::notice::notice_applies(sub.label)
        .then(|| crate::notice::detect_notice(sub.bytes))
        .flatten();
    if let Some((kind, spdx)) = notice {
        let source = match kind {
            crate::notice::NoticeKind::Standard => DetectionSource::StandardNotice,
            crate::notice::NoticeKind::Gnu => DetectionSource::GnuNotice,
        };
        return (exact_verdict(sub, source, spdx), None);
    }

    // Tokenize once; tiers 2, 3, and the containment scan all reuse
    // this single tokenization instead of re-tokenizing per tier.
    let input = LadderInput::new(sub.bytes);

    // Tier 2: askalono against the builtin SPDX store.
    // The store's askalono name IS the SPDX identifier for
    // builtin templates, so the template_name equals spdx[0].
    let whole = input.match_against(builtin);
    if !matches!(whole, StoreMatchOutcome::Found { .. }) {
        // Tier 2.5: the same store over the leading comment block. A
        // full MIT/BSD/ISC text pasted into a source header is diluted
        // below the threshold by the thousand lines of code after it.
        if let Some(StoreMatchOutcome::Found { spdx, score }) = header_match(sub, builtin) {
            return (
                PerFile {
                    label: sub.label.to_string(),
                    source: DetectionSource::AskalonoHeader,
                    spdx: vec![spdx.clone()],
                    score: Some(score),
                    low_confidence: None,
                    template_name: Some(spdx),
                },
                None,
            );
        }
    }
    // A tier-2 low-confidence hit is held, not returned: a curator who
    // booked this very header promoted a tier-3 pattern for it, and that
    // pattern must get its turn.
    let held_low = match whole {
        StoreMatchOutcome::Found { spdx, score } => {
            return (
                PerFile {
                    label: sub.label.to_string(),
                    source: DetectionSource::AskalonoBuiltin,
                    spdx: vec![spdx.clone()],
                    score: Some(score),
                    low_confidence: None,
                    template_name: Some(spdx),
                },
                None,
            );
        }
        StoreMatchOutcome::LowConfidence { spdx, score } => Some((spdx, score)),
        StoreMatchOutcome::None => None,
    };

    // Tier 3: askalono against license-mcp's custom store.
    // Askalono's `name` here is the corpus row's pattern_id
    // string; the caller-supplied lookup map translates that
    // to the SPDX expression the agent / aggregator wants.
    match input.match_against(custom) {
        StoreMatchOutcome::Found { spdx: template_name, score } => {
            let resolved_spdx = custom_spdx_by_template
                .get(&template_name)
                .cloned()
                .unwrap_or_else(|| template_name.clone());
            return (
                PerFile {
                    label: sub.label.to_string(),
                    source: DetectionSource::AskalonoCustom,
                    spdx: vec![resolved_spdx],
                    score: Some(score),
                    low_confidence: None,
                    template_name: Some(template_name),
                },
                None,
            );
        }
        StoreMatchOutcome::LowConfidence { spdx: template_name, score } => {
            // Low-confidence tier-3 hit. Surface the SPDX (via
            // the lookup map) for the UI even though we won't
            // auto-accept it. When tier 2 was low too, its
            // suggestion stands: an SPDX template outranks a header.
            if let Some(pf) = try_contained(sub, builtin, &input) {
                return (pf, None);
            }
            let (spdx, score) = held_low.unwrap_or_else(|| {
                let resolved = custom_spdx_by_template
                    .get(&template_name)
                    .cloned()
                    .unwrap_or(template_name);
                (resolved, score)
            });
            return low_confidence_verdict(sub, spdx, score);
        }
        StoreMatchOutcome::None => {}
    }

    if let Some((spdx, score)) = held_low {
        // A low-confidence whole-text hit is often a container file
        // (notice preamble + one license body); the containment scan
        // resolves those cleanly.
        if let Some(pf) = try_contained(sub, builtin, &input) {
            return (pf, None);
        }
        return low_confidence_verdict(sub, spdx, score);
    }

    // Tier 3.5: containment. A concatenated license file (notice
    // preamble + full license texts appended, the e2fsprogs-NOTICE
    // shape) defeats whole-text matching -- every region dilutes
    // every template's score. The keyword gate inside
    // `try_contained` keeps the expensive scan off headerless
    // source files (the bulk of residue).
    if let Some(pf) = try_contained(sub, builtin, &input) {
        return (pf, None);
    }

    // Tier 4: residue.
    residue(sub)
}

/// Tier 2.5: the builtin store over the file's leading comment block.
/// None when the file does not open with a comment block, when the
/// block is the whole file (the
/// whole-file match already read it), when it grants nothing, or when
/// it also names a license the notice readers see -- a second notice
/// in the same header, where one Found would drop the other.
fn header_match(sub: &Submission<'_>, builtin: &TemplateStore) -> Option<StoreMatchOutcome> {
    // Only a real comment block: for a file that does not open with one
    // the "header" is just its first 8 KiB, and a concatenated NOTICE
    // would match its first license and drop the rest.
    if is_prose_document(sub.label) {
        return None;
    }
    let text = first_utf8_snippet(sub.bytes, UNKNOWN_SNIPPET_BYTES);
    let end = header_block_end(&text)?;
    let header = text[..end].trim_end();
    if header.len() >= sub.bytes.len() || !has_grant_language(header.as_bytes()) {
        return None;
    }
    if crate::notice::names_a_license(header.as_bytes()) {
        return None;
    }
    let prepared = PreparedText::from_bytes(header.as_bytes())?;
    Some(match_store_prepared(&prepared, builtin))
}

/// A fuzzy hit too weak to book: no SPDX on the row, the suggestion
/// carried for review, and a resolvable unknown.
fn low_confidence_verdict(sub: &Submission<'_>, spdx: String, score: f32) -> (PerFile, Option<Unknown>) {
    let unknown = low_confidence_unknown(sub, spdx.clone(), score);
    (
        PerFile {
            label: sub.label.to_string(),
            source: DetectionSource::LowConfidence,
            spdx: Vec::new(),
            score: None,
            low_confidence: Some(LowConfidenceHit { spdx, score }),
            template_name: None,
        },
        Some(unknown),
    )
}

/// The per-file row for a tier that reads its answer exactly: no
/// score, no template.
fn exact_verdict(sub: &Submission<'_>, source: DetectionSource, spdx: String) -> PerFile {
    PerFile {
        label: sub.label.to_string(),
        source,
        spdx: vec![spdx],
        score: None,
        low_confidence: None,
        template_name: None,
    }
}

/// Build the tier-4 residue outcome: a NoMatch verdict plus an
/// Unknown with a stable id so the agent can call resolve_unknown
/// on it. The MCP layer replaces the id with a persisted-row id
/// from the unknowns table; standalone callers see the synthetic
/// ULID. Shared with the keyword pre-gate, which short-circuits
/// here for plain source.
fn residue(sub: &Submission<'_>) -> (PerFile, Option<Unknown>) {
    let id = ulid::Ulid::new().to_string();
    let snippet = evidence_snippet(sub);
    (
        PerFile {
            label: sub.label.to_string(),
            source: DetectionSource::NoMatch,
            spdx: Vec::new(),
            score: None,
            low_confidence: None,
            template_name: None,
        },
        Some(Unknown {
            id,
            label: sub.label.to_string(),
            snippet,
            suggested_spdx: None,
            suggested_score: None,
        }),
    )
}

/// Containment attempt: when the whole-text match was not a clean
/// Found (low-confidence or nothing) and the text looks
/// license-shaped, ask askalono for the licenses contained within.
/// Some(per_file) on success, None to fall back to the ladder's
/// original outcome.
fn try_contained(
    sub: &Submission<'_>,
    builtin: &TemplateStore,
    input: &LadderInput,
) -> Option<PerFile> {
    if !containment_candidate(sub) {
        return None;
    }
    let mut contained = input.contained(builtin, crate::HIGH_CONFIDENCE);
    // Elimination starts from the best whole-document candidate; for an
    // attribution document against the full SPDX store that is often a
    // near-variant sibling that refines short, and nothing is found.
    // TopDown reads each license text on its own, at a cost that is
    // only paid for a file named as a license document.
    if contained.is_empty()
        && license_document_name(sub.label)
        && sub.bytes.len() <= TOPDOWN_MAX_BYTES
    {
        contained = input.contained_topdown(builtin, crate::HIGH_CONFIDENCE);
    }
    if contained.is_empty() {
        return None;
    }
    let min_score = contained
        .iter()
        .map(|(_, s)| *s)
        .fold(f32::INFINITY, f32::min);
    Some(PerFile {
        label: sub.label.to_string(),
        source: DetectionSource::AskalonoContained,
        spdx: contained.into_iter().map(|(name, _)| name).collect(),
        score: Some(min_score),
        low_confidence: None,
        template_name: None,
    })
}

/// Is this unknown worth a journal row? A suggestion is always
/// evidence; otherwise the snippet must carry GRANT language --
/// "licensed under", "permission", "redistribute", "public
/// domain" -- not merely a copyright line or the word "license".
/// A bare `Copyright (C) 2007 Someone` header matches nothing,
/// teaches nothing, and burns reviewer time three highlighted
/// words at a time; it is no-signal collateral the aggregator
/// already ignores. Counted, not stored.
pub fn unknown_worth_persisting(u: &Unknown) -> bool {
    u.suggested_spdx.is_some() || has_grant_language(u.snippet.as_bytes())
}

/// Cap on non-document files eligible for the containment scan.
/// Small files are cheap to scan regardless of name; above this, a
/// license-worded file must LOOK like a license document by name.
const CONTAINMENT_SMALL_FILE_BYTES: usize = 8 * 1024;

/// Gate in front of the containment scan. The scan exists for
/// concatenated license DOCUMENTS (a NOTICE that is a preamble
/// plus full license texts); it is far too expensive to run on
/// every license-worded source file -- gcc has ~100k files whose
/// GPL header notice trips the keyword check, and Elimination over
/// each multi-hundred-KB file turns one scan into hours. Eligible:
/// license-ish basename (LICENSE/COPYING/NOTICE/...) at any size,
/// or any small file -- bounded LCS cost -- that carries
/// license-shaped language. Big source files with header notices
/// are tier-3 pattern territory (the curation loop), not
/// containment territory.
fn containment_candidate(sub: &Submission<'_>) -> bool {
    if !license_document_name(sub.label) && sub.bytes.len() > CONTAINMENT_SMALL_FILE_BYTES {
        return false;
    }
    has_grant_language(sub.bytes)
}

/// Largest file the TopDown containment fallback reads. Its cost grows
/// with length against the whole SPDX store (a 3.7 KiB ATTRIBUTION.md is
/// ~0.75 s); attribution documents are small, and a long README is prose
/// with at most a pointer to the license.
const TOPDOWN_MAX_BYTES: usize = 16 * 1024;

/// LICENSE, COPYING, NOTICE, ATTRIBUTION, README, ...: a basename that
/// says the file is about licensing, at any size.
fn license_document_name(label: &str) -> bool {
    let base = label.rsplit('/').next().unwrap_or(label).to_ascii_lowercase();
    const DOC_NAMES: &[&str] = &[
        "license", "licence", "copying", "notice", "copyright", "legal", "readme",
        "attribution",
    ];
    DOC_NAMES.iter().any(|n| base.contains(n))
}

/// Cheap gate shared by the containment scan and persistence
/// triage: does the text GRANT anything? License bodies and
/// notices always carry grant verbs; a bare copyright line, a
/// "see the LICENSE file" aside, or the word "license" in prose
/// do not. Headerless source files (the bulk of residue) fail in
/// microseconds.
fn has_grant_language(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    // ASCII-only folding: every GRANTS needle is ASCII, and the only
    // two non-ASCII chars in Unicode whose lowering reaches ASCII are
    // U+212A KELVIN SIGN -> "k" (no needle has a `k`) and U+0130 ->
    // "i" + U+0307 (no needle ends in `i`, and the combining mark
    // breaks any longer match). So this cannot change a verdict, and
    // it drops a full copy of every candidate file.
    let lower = text.to_ascii_lowercase();
    const GRANTS: &[&str] = &[
        "permission",
        "permitted",
        "redistribut",
        "licensed under",
        "license as published",
        "terms of the",
        "public domain",
        "warranty",
        "free software",
        "spdx-license-identifier",
    ];
    GRANTS.iter().any(|sig| lower.contains(sig))
}

/// Build the resolvable [`Unknown`] for a low-confidence askalono
/// hit. It rides the same persistence + `resolve_unknown` path as
/// residue, but carries `suggested_spdx` so the agent can confirm
/// the match as-is (seeding a tier-3 header-snippet pattern) or
/// correct it. The snippet is the file head, same as residue, so
/// the resulting pattern matches future copies of that header.
fn low_confidence_unknown(sub: &Submission<'_>, suggested_spdx: String, score: f32) -> Unknown {
    Unknown {
        id: ulid::Ulid::new().to_string(),
        label: sub.label.to_string(),
        snippet: evidence_snippet(sub),
        suggested_spdx: Some(suggested_spdx),
        suggested_score: Some(score),
    }
}

/// Capture the license-bearing head of a file. Decodes up to `cap`
/// bytes of UTF-8 (the backstop ceiling), then -- when the text opens
/// with a comment header -- trims to the end of that leading
/// comment+blank block, stopping at the first line of real code so the
/// snippet is the header alone, not the header plus trailing source.
/// Files that do not open with a comment (plain LICENSE / COPYING, data
/// files) keep the full capped head. A header that runs past the cap
/// keeps the full capped head too.
/// The review evidence for one file: its leading comment header, or
/// for a prose document its whole capped head. In Markdown a `#` line
/// is a heading, not a comment, and trimming at it left ATTRIBUTION.md
/// files as the single line "# Attribution" -- evidence nobody can judge.
fn evidence_snippet(sub: &Submission<'_>) -> String {
    if is_prose_document(sub.label) {
        first_utf8_snippet(sub.bytes, UNKNOWN_SNIPPET_BYTES)
    } else {
        header_snippet(sub.bytes, UNKNOWN_SNIPPET_BYTES)
    }
}

/// Markup and plain-text documents, whose `#` lines are not comments.
fn is_prose_document(label: &str) -> bool {
    let base = label.rsplit('/').next().unwrap_or(label).to_ascii_lowercase();
    [".md", ".markdown", ".rst", ".txt", ".adoc", ".org"]
        .iter()
        .any(|ext| base.ends_with(ext))
}

fn header_snippet(bytes: &[u8], cap: usize) -> String {
    let text = first_utf8_snippet(bytes, cap);
    match header_block_end(&text) {
        Some(end) => text[..end].trim_end().to_string(),
        None => text,
    }
}

/// Byte offset of the first real-code line after a leading comment
/// header, or `None` when the text does not open with a comment (no
/// trimming) or the header runs to the end of the captured text. Tracks
/// `/* ... */` block state and recognizes `//`, `;`, and `#` line
/// comments; a `#` line is a comment only when it is not a C
/// preprocessor directive (so a file that opens with `#include` is code,
/// not a script header).
fn header_block_end(text: &str) -> Option<usize> {
    let mut in_block = false;
    let mut opened = false;
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();
        let body = line.trim();

        if in_block {
            if body.contains("*/") {
                in_block = false;
            }
            continue;
        }
        if body.is_empty() || body.starts_with("#!") {
            continue;
        }
        if body.starts_with("/*") {
            opened = true;
            if !block_closes_on_line(body) {
                in_block = true;
            }
            continue;
        }
        if body.starts_with("//") || body.starts_with(';') || is_hash_comment(body) {
            opened = true;
            continue;
        }
        return if opened { Some(line_start) } else { None };
    }
    None
}

/// True when a line that opened a `/* ... */` block also closes it on
/// the same line (a one-line `/* ... */` comment).
fn block_closes_on_line(body: &str) -> bool {
    match body.find("/*") {
        Some(i) => body[i + 2..].contains("*/"),
        None => false,
    }
}

/// A `#`-prefixed line is a comment (shell / Python / make) unless it is
/// a C preprocessor directive, which is code. The directive must
/// follow the `#` immediately: real-world directives are written
/// `#if` / `#include`, while a shell comment whose prose happens to
/// start with one of the keywords is written `# if you distribute
/// this file ...` -- the ltmain.sh license block lost its exception
/// sentence to exactly that misread. (The space-padded `# include`
/// form is legal C but effectively extinct; prose is not.)
fn is_hash_comment(body: &str) -> bool {
    if !body.starts_with('#') || body.starts_with("#!") {
        return false;
    }
    let rest = &body[1..];
    if rest.starts_with(char::is_whitespace) {
        return true;
    }
    const DIRECTIVES: &[&str] = &[
        "include", "define", "if", "ifdef", "ifndef", "endif", "else", "elif", "undef",
        "pragma", "error", "warning", "import", "line",
    ];
    !DIRECTIVES.iter().any(|d| {
        rest.strip_prefix(d)
            .is_some_and(|after| after.chars().next().is_none_or(|c| !c.is_ascii_alphanumeric()))
    })
}

/// Extract up to `max_bytes` of UTF-8 from the start of
/// `bytes`. Returns an empty string when the leading bytes are
/// not valid UTF-8; the snippet exists to give the agent
/// context, so an unreadable head is "no snippet" not
/// "corrupted snippet."
fn first_utf8_snippet(bytes: &[u8], max_bytes: usize) -> String {
    let take = bytes.len().min(max_bytes);
    // `valid_up_to` IS the longest valid prefix, so one decode
    // attempt answers both cases -- a window that cut a codepoint in
    // half, and bytes that were never text. Shrinking the window a
    // byte at a time and re-decoding gave the same answer, but a
    // binary file (no valid prefix at all) walked the whole 8 KiB
    // window once per byte, and every binary file in a tree lands
    // here.
    match std::str::from_utf8(&bytes[..take]) {
        Ok(s) => s.to_string(),
        Err(e) => std::str::from_utf8(&bytes[..e.valid_up_to()])
            .unwrap_or_default()
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TemplateStore;

    const MIT_TEMPLATE: &str = "\
MIT License

Copyright (c) <year> <copyright holders>

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the \"Software\"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the
following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.

THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO
EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
USE OR OTHER DEALINGS IN THE SOFTWARE.
";

    const MIT_REAL_INSTANCE: &[u8] = b"\
MIT License

Copyright (c) 2024 Example Project Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the \"Software\"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
";

    const CUSTOM_HEADER: &str = "\
This file is part of the Example Project. Permission is hereby granted, free
of charge, to any person obtaining a copy of this software, subject to the
terms of the MIT license. The software is provided as-is, with no warranty of
any kind. See the accompanying LICENSE file for the full text. Use at your
own risk and please do not bother the maintainers about anything obvious.
";

    /// MIT minus the warranty-disclaimer block -- a real-world
    /// variant that partially matches the MIT template and scores
    /// in the low-confidence band (~0.69) against it.
    const MIT_PARTIAL: &[u8] = b"\
MIT License

Copyright (c) 2024 Example Project Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the \"Software\"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
";

    fn builtin_with_mit() -> TemplateStore {
        let mut s = TemplateStore::empty();
        s.add("MIT", MIT_TEMPLATE);
        s
    }

    fn empty() -> TemplateStore {
        TemplateStore::empty()
    }

    fn no_lookup() -> HashMap<String, String> {
        HashMap::new()
    }

    fn sub<'a>(label: &'a str, bytes: &'a [u8]) -> Submission<'a> {
        Submission { label, bytes }
    }

    #[test]
    fn empty_submission_list_returns_empty_report() {
        let r = scan_submissions(&[], &empty(), &empty(), &no_lookup(), &HashSet::new());
        assert!(r.per_file.is_empty());
        assert!(r.unknowns.is_empty());
        assert_eq!(r.stats.submitted, 0);
    }

    #[test]
    fn tier_one_spdx_tag_wins_over_everything() {
        // Even with a builtin store loaded that WOULD also match,
        // the SPDX tag short-circuits and the per-file source is
        // SpdxTag.
        let bytes =
            b"// SPDX-License-Identifier: MIT\nint main(void) { return 0; }\n";
        let r = scan_submissions(
            &[sub("foo.c", bytes)],
            &builtin_with_mit(),
            &empty(),
            &no_lookup(),
            &HashSet::new(),
        );
        assert_eq!(r.per_file.len(), 1);
        let pf = &r.per_file[0];
        assert_eq!(pf.source, DetectionSource::SpdxTag);
        assert_eq!(pf.spdx, vec!["MIT".to_string()]);
        assert!(pf.score.is_none());
        assert!(pf.template_name.is_none(), "tier 1 sets no template_name");
        assert_eq!(r.stats.spdx_tag, 1);
        assert_eq!(r.stats.askalono_builtin, 0);
        assert!(r.unknowns.is_empty());
    }

    #[test]
    fn tier_one_spdx_tag_conflict_surfaces_all_values() {
        let bytes = b"// SPDX-License-Identifier: MIT\n\
                      /* SPDX-License-Identifier: GPL-3.0-or-later */\n\
                      int x;\n";
        let r = scan_submissions(
            &[sub("foo.c", bytes)],
            &empty(),
            &empty(),
            &no_lookup(),
            &HashSet::new(),
        );
        let pf = &r.per_file[0];
        assert_eq!(pf.source, DetectionSource::SpdxTagConflict);
        assert_eq!(pf.spdx.len(), 2);
        assert!(pf.spdx.contains(&"MIT".to_string()));
        assert!(pf.spdx.contains(&"GPL-3.0-or-later".to_string()));
        assert_eq!(r.stats.spdx_tag_conflict, 1);
    }

    #[test]
    fn tier_two_askalono_builtin_matches_when_no_spdx_tag() {
        let r = scan_submissions(
            &[sub("LICENSE", MIT_REAL_INSTANCE)],
            &builtin_with_mit(),
            &empty(),
            &no_lookup(),
            &HashSet::new(),
        );
        let pf = &r.per_file[0];
        assert_eq!(pf.source, DetectionSource::AskalonoBuiltin);
        assert_eq!(pf.spdx, vec!["MIT".to_string()]);
        assert_eq!(
            pf.template_name.as_deref(),
            Some("MIT"),
            "tier 2 template_name equals the SPDX since that IS the askalono name"
        );
        assert!(pf.score.unwrap() >= crate::HIGH_CONFIDENCE);
        assert_eq!(r.stats.askalono_builtin, 1);
        assert!(r.unknowns.is_empty());
    }

    #[test]
    fn tier_three_custom_store_translates_template_name_to_spdx_via_lookup() {
        // Mimics what the journal layer feeds in: store is keyed
        // by a pseudo pattern_id; lookup maps it to the real SPDX.
        let mut custom = TemplateStore::empty();
        custom.add("01PATTERN0001", CUSTOM_HEADER);
        let mut lookup: HashMap<String, String> = HashMap::new();
        lookup.insert("01PATTERN0001".to_string(), "MIT".to_string());
        let r = scan_submissions(
            &[sub("src/foo.c", CUSTOM_HEADER.as_bytes())],
            &empty(),
            &custom,
            &lookup,
            &HashSet::new(),
        );
        let pf = &r.per_file[0];
        assert_eq!(pf.source, DetectionSource::AskalonoCustom);
        assert_eq!(pf.spdx, vec!["MIT".to_string()]);
        assert_eq!(
            pf.template_name.as_deref(),
            Some("01PATTERN0001"),
            "tier 3 template_name is the corpus pattern_id, used by callers to bump hit_count"
        );
        assert!(pf.score.unwrap() >= crate::HIGH_CONFIDENCE);
        assert_eq!(r.stats.askalono_custom, 1);
    }

    #[test]
    fn tier_three_lookup_missing_falls_back_to_template_name() {
        // Standalone callers that don't supply a lookup get the
        // template name as the "spdx" -- the function stays
        // usable without journal-side machinery.
        let mut custom = TemplateStore::empty();
        custom.add("MIT", CUSTOM_HEADER);
        let r = scan_submissions(
            &[sub("src/foo.c", CUSTOM_HEADER.as_bytes())],
            &empty(),
            &custom,
            &no_lookup(),
            &HashSet::new(),
        );
        let pf = &r.per_file[0];
        assert_eq!(pf.source, DetectionSource::AskalonoCustom);
        assert_eq!(pf.spdx, vec!["MIT".to_string()]);
        assert_eq!(pf.template_name.as_deref(), Some("MIT"));
    }

    /// A source file: `header` as a C comment block, then enough code
    /// to dilute a whole-file match below the threshold.
    fn source_with_header(header: &str) -> Vec<u8> {
        let mut f = String::from("/*\n");
        for line in header.lines() {
            f.push_str(" * ");
            f.push_str(line);
            f.push('\n');
        }
        f.push_str(" */\n\n#include <stdio.h>\n\n");
        for i in 0..400 {
            f.push_str(&format!("static int frob_{i}(int x) {{ return x * {i} + frob_table[{i}]; }}\n"));
        }
        f.into_bytes()
    }

    #[test]
    fn a_license_text_in_a_source_header_matches_on_the_header() {
        let mit = std::str::from_utf8(MIT_REAL_INSTANCE).unwrap();
        let file = source_with_header(mit);
        let r = scan_submissions(&[sub("src/imrat.c", &file)], &builtin_with_mit(), &empty(), &no_lookup(), &HashSet::new());
        let pf = &r.per_file[0];
        assert_eq!(pf.source, DetectionSource::AskalonoHeader, "{pf:?}");
        assert_eq!(pf.spdx, vec!["MIT".to_string()]);
        assert!(pf.score.unwrap() >= crate::HIGH_CONFIDENCE);
        assert_eq!(r.stats.askalono_header, 1);
        assert!(r.unknowns.is_empty());
    }

    #[test]
    fn the_header_pass_stands_down_beside_a_second_license_or_without_a_comment() {
        let mit = std::str::from_utf8(MIT_REAL_INSTANCE).unwrap();
        let two = format!("{mit}\nParts of this file are licensed under the GNU GPL v2.");
        let file = source_with_header(&two);
        let r = scan_submissions(&[sub("src/a.c", &file)], &builtin_with_mit(), &empty(), &no_lookup(), &HashSet::new());
        assert_ne!(r.per_file[0].source, DetectionSource::AskalonoHeader);

        // No leading comment: the "header" would just be the first
        // 8 KiB, which is not a header.
        let mut bare = format!("{mit}\n\n").into_bytes();
        bare.extend(std::iter::repeat_n(b"int frob(int x) { return x * 3 + table[x]; }\n".as_slice(), 400).flatten());
        let r = scan_submissions(&[sub("src/b.c", &bare)], &builtin_with_mit(), &empty(), &no_lookup(), &HashSet::new());
        assert_ne!(r.per_file[0].source, DetectionSource::AskalonoHeader);
    }

    #[test]
    fn a_markdown_heading_is_not_a_comment_header() {
        let md = b"# Attribution\n\nglam's quaternion code is derived from DirectXMath,\n\
                   licensed under the MIT license.\n";
        let r = scan_submissions(&[sub("glam-0.29.3/ATTRIBUTION.md", md)], &empty(), &empty(), &no_lookup(), &HashSet::new());
        assert_eq!(r.unknowns[0].snippet, std::str::from_utf8(md).unwrap());
        // A shell script's `#` header is still trimmed at the first code line.
        let sh = b"# Copyright 2020 X\n# Licensed under the terms of the Frobnitz license.\n\necho hi\n";
        let r = scan_submissions(&[sub("tools/run.sh", sh)], &empty(), &empty(), &no_lookup(), &HashSet::new());
        assert!(!r.unknowns[0].snippet.contains("echo"), "{:?}", r.unknowns[0].snippet);
    }

    #[test]
    fn concatenated_notice_matches_via_containment_tier() {
        // The e2fsprogs-NOTICE shape: a custom multi-license notice
        // paragraph with a full license text appended. Whole-text
        // matching dilutes below the floor; the containment rung
        // must still book the appended body as a real match that
        // feeds the aggregate.
        let notice = "This package, the EXAMPLE filesystem utilities, are made \
available under the GNU Public License version 2, with the exception of the \
lib/foo library which is made available under an MIT-style license. Please \
see lib/foo/COPYING for more details. The most recent officially distributed \
version can be found at https://example.org. If you need to make a \
distribution, that's the one you should use.\n\n\
----------------------------------------------------------------------\n\n";
        let mut combined = notice.as_bytes().to_vec();
        combined.extend_from_slice(MIT_REAL_INSTANCE);

        let r = scan_submissions(
            &[sub("NOTICE", &combined)],
            &builtin_with_mit(),
            &empty(),
            &no_lookup(),
            &HashSet::new(),
        );
        let pf = &r.per_file[0];
        assert_eq!(pf.source, DetectionSource::AskalonoContained, "{pf:?}");
        assert_eq!(pf.spdx, vec!["MIT".to_string()]);
        assert!(pf.score.unwrap() >= crate::HIGH_CONFIDENCE);
        assert_eq!(r.stats.askalono_contained, 1);
        assert!(r.unknowns.is_empty(), "a contained match is not an unknown");
    }

    #[test]
    fn headerless_source_skips_the_containment_scan() {
        // No license-shaped language at all: the keyword gate must
        // short-circuit straight to residue (the containment scan is
        // too expensive to run on every plain source file).
        assert!(!has_grant_language(b"int main(void) { return 7; }\n"));
        // A bare copyright line grants nothing -- noise, not evidence.
        assert!(!has_grant_language(b"# Copyright (c) Example\n"));
        assert!(has_grant_language(b"# Copyright (c) Example. Licensed under the MIT license.\n"));
        assert!(has_grant_language(b"/* This code is in the public domain. */\n"));
        assert!(!has_grant_language(&[0xff, 0xfe]));
    }

    #[test]
    fn containment_gate_is_doc_name_or_small_file() {
        let header = b"/* Copyright (c) Example. Licensed under the GPL. */\n";
        // A small license-worded file qualifies whatever its name.
        assert!(containment_candidate(&sub("src/util.c", header)));
        // A BIG license-worded file qualifies only under a document
        // name -- gcc-class source headers must not pay for the
        // Elimination scan.
        let mut big = header.to_vec();
        big.resize(CONTAINMENT_SMALL_FILE_BYTES + 1, b'x');
        assert!(!containment_candidate(&sub("gcc/expr.cc", &big)));
        assert!(containment_candidate(&sub("e2fsprogs-1.47.4/NOTICE", &big)));
        assert!(containment_candidate(&sub("lib/uuid/COPYING", &big)));
        assert!(containment_candidate(&sub("README.md", &big)));
        // Document-named but no license language at all: still skipped.
        assert!(!containment_candidate(&sub("NOTICE", b"hello world\n")));
    }

    #[test]
    fn unknown_falls_through_to_residue_and_gets_stable_id() {
        let unrelated =
            b"int main(void) { fprintf(stderr, \"hello\\n\"); return 42; }\n";
        let r = scan_submissions(
            &[sub("src/main.c", unrelated)],
            &builtin_with_mit(),
            &empty(),
            &no_lookup(),
            &HashSet::new(),
        );
        let pf = &r.per_file[0];
        assert_eq!(pf.source, DetectionSource::NoMatch);
        assert!(pf.spdx.is_empty());
        assert_eq!(r.unknowns.len(), 1);
        let u = &r.unknowns[0];
        assert_eq!(u.label, "src/main.c");
        assert_eq!(u.id.len(), 26, "ULID is 26 chars");
        assert!(u.snippet.contains("hello"), "snippet = {:?}", u.snippet);
        assert_eq!(r.stats.unknowns, 1);
    }

    #[test]
    fn excluded_snippet_suppresses_the_unknown() {
        // First scan a residue file to learn the exact snippet the
        // ladder would persist, then put that snippet on the
        // suppression set and confirm the rescan emits no unknown.
        let residue = b"int main(void) { fprintf(stderr, \"hello\\n\"); return 42; }\n";
        let first = scan_submissions(
            &[sub("src/main.c", residue)],
            &builtin_with_mit(),
            &empty(),
            &no_lookup(),
            &HashSet::new(),
        );
        let snippet = first.unknowns[0].snippet.clone();

        let mut excluded = HashSet::new();
        excluded.insert(snippet);
        let r = scan_submissions(
            &[sub("src/main.c", residue)],
            &builtin_with_mit(),
            &empty(),
            &no_lookup(),
            &excluded,
        );
        assert_eq!(r.per_file[0].source, DetectionSource::Excluded);
        assert!(r.unknowns.is_empty(), "no unknown is emitted for a suppressed snippet");
        assert_eq!(r.stats.excluded, 1);
        assert_eq!(r.stats.unknowns, 0);

        // A real match is never suppressed -- only would-be unknowns
        // are checked, so an MIT LICENSE still resolves even if its
        // text were (nonsensically) on the set.
        let mit = scan_submissions(
            &[sub("LICENSE", MIT_REAL_INSTANCE)],
            &builtin_with_mit(),
            &empty(),
            &no_lookup(),
            &excluded,
        );
        assert_eq!(mit.per_file[0].source, DetectionSource::AskalonoBuiltin);
    }

    #[test]
    fn multiple_submissions_each_get_classified_independently() {
        let r = scan_submissions(
            &[
                sub(
                    "src/spdx_tagged.c",
                    b"// SPDX-License-Identifier: Apache-2.0\nint x;\n",
                ),
                sub("LICENSE", MIT_REAL_INSTANCE),
                sub("src/random.c", b"int main(void) { return 7; }\n"),
            ],
            &builtin_with_mit(),
            &empty(),
            &no_lookup(),
            &HashSet::new(),
        );
        assert_eq!(r.per_file.len(), 3);
        assert_eq!(r.per_file[0].source, DetectionSource::SpdxTag);
        assert_eq!(r.per_file[1].source, DetectionSource::AskalonoBuiltin);
        assert_eq!(r.per_file[2].source, DetectionSource::NoMatch);
        assert_eq!(r.unknowns.len(), 1);
        assert_eq!(r.stats.submitted, 3);
        assert_eq!(r.stats.spdx_tag, 1);
        assert_eq!(r.stats.askalono_builtin, 1);
        assert_eq!(r.stats.unknowns, 1);
    }

    #[test]
    fn detection_source_wire_form_is_snake_case_stable() {
        // The serde rename_all locks the wire shape. Pin it so
        // an accidental Display impl tweak doesn't silently
        // break consumers.
        assert_eq!(DetectionSource::SpdxTag.as_str(), "spdx_tag");
        assert_eq!(
            DetectionSource::SpdxTagConflict.as_str(),
            "spdx_tag_conflict"
        );
        assert_eq!(DetectionSource::GnuNotice.as_str(), "gnu_notice");
        assert_eq!(
            DetectionSource::AskalonoBuiltin.as_str(),
            "askalono_builtin"
        );
        assert_eq!(
            DetectionSource::AskalonoCustom.as_str(),
            "askalono_custom"
        );
        assert_eq!(
            DetectionSource::AskalonoContained.as_str(),
            "askalono_contained"
        );
        assert_eq!(DetectionSource::LowConfidence.as_str(), "low_confidence");
        assert_eq!(DetectionSource::NoMatch.as_str(), "no_match");
    }

    #[test]
    fn header_snippet_trims_multiblock_header_at_first_code_line() {
        // The OpenBSD strlcpy.c shape libbsd vendors: an RCS-tag
        // one-line comment, a blank, the ISC license block, then code.
        let file = b"/*\t$OpenBSD: strlcpy.c,v 1.12 millert Exp $\t*/\n\
\n\
/*\n\
 * Copyright (c) 1998 Todd C. Miller\n\
 *\n\
 * Permission to use, copy, modify, and distribute this software.\n\
 */\n\
\n\
#include <sys/types.h>\n\
#include <string.h>\n\
\n\
size_t strlcpy(char *dst, const char *src, size_t siz) { return 0; }\n";
        let snip = header_snippet(file, UNKNOWN_SNIPPET_BYTES);
        assert!(snip.contains("$OpenBSD"), "keeps the RCS tag block");
        assert!(snip.contains("Permission to use"), "keeps the license block");
        assert!(snip.trim_end().ends_with("*/"), "ends at the header close: {snip:?}");
        assert!(!snip.contains("#include"), "stops before code: {snip:?}");
        assert!(!snip.contains("strlcpy(char"), "stops before code");
    }

    #[test]
    fn header_snippet_handles_slash_slash_and_hash_headers() {
        let cpp = b"// Copyright 2020 Example\n// Licensed under MIT.\nint main() {}\n";
        let snip = header_snippet(cpp, UNKNOWN_SNIPPET_BYTES);
        assert_eq!(snip, "// Copyright 2020 Example\n// Licensed under MIT.");

        let sh = b"#!/bin/sh\n# Copyright 2020 Example\n# SPDX stuff\necho hi\n";
        let snip = header_snippet(sh, UNKNOWN_SNIPPET_BYTES);
        assert!(snip.contains("# Copyright"), "keeps the # header: {snip:?}");
        assert!(!snip.contains("echo hi"), "stops before code: {snip:?}");
    }

    #[test]
    fn hash_comment_prose_starting_with_a_directive_word_stays_a_comment() {
        // The ltmain.sh regression: "# if you distribute this file"
        // is license prose, not a preprocessor directive -- the
        // header trimmer was ending the license block right before
        // the Libtool exception sentence because of it.
        let file = b"# GNU Libtool is free software; you can redistribute it.\n\
#\n\
# As a special exception to the GNU General Public License,\n\
# if you distribute this file as part of a program or library that\n\
# is built using GNU Libtool, you may include this file under the\n\
# same distribution terms that you use for the rest of that program.\n\
\n\
PROGRAM=libtool\n";
        let snip = header_snippet(file, UNKNOWN_SNIPPET_BYTES);
        assert!(snip.contains("if you distribute"), "{snip:?}");
        assert!(snip.contains("rest of that program"), "{snip:?}");
        assert!(!snip.contains("PROGRAM="), "{snip:?}");
        // The no-space C forms are still code.
        assert!(!is_hash_comment("#if defined(FOO)"));
        assert!(!is_hash_comment("#include <stdio.h>"));
        assert!(is_hash_comment("# if you distribute this file"));
    }

    #[test]
    fn header_snippet_keeps_full_head_for_markerless_and_code_first_files() {
        // A plain LICENSE body (no comment markers) is not trimmed.
        let license = b"ISC License\n\nPermission to use, copy, modify ...\n";
        assert_eq!(
            header_snippet(license, UNKNOWN_SNIPPET_BYTES),
            first_utf8_snippet(license, UNKNOWN_SNIPPET_BYTES),
        );
        // A file that opens with `#include` is code, not a # header, so
        // there is no leading comment to trim to -- keep the capped head.
        let code = b"#include <stdio.h>\nint main() { return 0; }\n";
        assert_eq!(
            header_snippet(code, UNKNOWN_SNIPPET_BYTES),
            first_utf8_snippet(code, UNKNOWN_SNIPPET_BYTES),
        );
    }

    #[test]
    fn first_utf8_snippet_truncates_cleanly_on_codepoint_boundary() {
        // Stuff a multi-byte UTF-8 char that would straddle the
        // max boundary. The snippet should not include a
        // half-encoded sequence.
        let mut bytes = vec![b'a'; UNKNOWN_SNIPPET_BYTES - 1];
        // U+00E9 is 2 bytes in UTF-8; placing it so it
        // crosses the budget forces truncation.
        bytes.extend_from_slice("\u{e9}".as_bytes());
        bytes.extend(std::iter::repeat_n(b'b', 50));
        let snip = first_utf8_snippet(&bytes, UNKNOWN_SNIPPET_BYTES);
        // The snippet must be valid UTF-8 (the function returns
        // a String; this is by construction) and short enough
        // not to include the trailing 'b's beyond budget.
        assert!(snip.is_ascii() || snip.ends_with("a"));
        assert!(snip.len() <= UNKNOWN_SNIPPET_BYTES);
        assert!(!snip.contains('b'), "must not include bytes past budget");
    }

    #[test]
    fn first_utf8_snippet_empty_for_invalid_leading_bytes() {
        let bytes: &[u8] = &[0xff, 0xfe, 0xfd, b'a', b'b', b'c'];
        // The leading invalid bytes shrink the window to zero
        // since every prefix starts with 0xff which is not the
        // first byte of any UTF-8 sequence.
        let snip = first_utf8_snippet(bytes, 6);
        assert!(snip.is_empty());
    }

    #[test]
    fn unknowns_get_distinct_ids_across_one_call() {
        let r = scan_submissions(
            &[
                sub("a.bin", b"random bytes alpha"),
                sub("b.bin", b"random bytes beta"),
                sub("c.bin", b"random bytes gamma"),
            ],
            &empty(),
            &empty(),
            &no_lookup(),
            &HashSet::new(),
        );
        assert_eq!(r.unknowns.len(), 3);
        let mut ids: Vec<&str> = r.unknowns.iter().map(|u| u.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 3, "ULIDs must be distinct per unknown");
    }

    #[test]
    fn low_confidence_unknown_carries_suggestion_and_head_snippet() {
        let u = low_confidence_unknown(
            &sub("src/strlcpy.c", b"/* ISC permission grant header */\nint code;\n"),
            "ISC".to_string(),
            0.63,
        );
        assert_eq!(u.label, "src/strlcpy.c");
        assert_eq!(u.suggested_spdx.as_deref(), Some("ISC"));
        assert_eq!(u.id.len(), 26, "ULID is 26 chars");
        assert!(u.snippet.contains("ISC permission grant"));
    }

    #[test]
    fn low_confidence_match_emits_resolvable_unknown_with_suggestion() {
        // A header that only partially matches the MIT template
        // lands in the low-confidence band. It must surface as a
        // resolvable unknown carrying the suggested SPDX -- the
        // curation path that lets the agent confirm it and seed a
        // tier-3 header pattern -- while the per-file row keeps the
        // hit for audit. Residue counter stays zero.
        let r = scan_submissions(
            &[sub("LICENSE.partial", MIT_PARTIAL)],
            &builtin_with_mit(),
            &empty(),
            &no_lookup(),
            &HashSet::new(),
        );
        let pf = &r.per_file[0];
        assert_eq!(pf.source, DetectionSource::LowConfidence);
        let hit = pf.low_confidence.as_ref().expect("low_confidence hit present");
        assert_eq!(hit.spdx, "MIT");
        assert!(hit.score >= crate::LOW_CONFIDENCE && hit.score < crate::HIGH_CONFIDENCE);

        assert_eq!(r.unknowns.len(), 1, "low-confidence hit is resolvable");
        let u = &r.unknowns[0];
        assert_eq!(u.label, "LICENSE.partial");
        assert_eq!(u.suggested_spdx.as_deref(), Some("MIT"));
        assert!(u.snippet.contains("Permission is hereby granted"));

        assert_eq!(r.stats.low_confidence, 1);
        assert_eq!(r.stats.unknowns, 0, "low-confidence is not residue");
    }

    #[test]
    fn a_promoted_pattern_wins_over_a_low_confidence_builtin_hit() {
        let mut custom = TemplateStore::empty();
        custom.add("01PATTERN0001", std::str::from_utf8(MIT_PARTIAL).unwrap());
        let mut lookup = HashMap::new();
        lookup.insert("01PATTERN0001".to_string(), "MIT".to_string());
        let r = scan_submissions(
            &[sub("LICENSE.partial", MIT_PARTIAL)],
            &builtin_with_mit(),
            &custom,
            &lookup,
            &HashSet::new(),
        );
        let pf = &r.per_file[0];
        assert_eq!(pf.source, DetectionSource::AskalonoCustom, "{pf:?}");
        assert_eq!(pf.spdx, ["MIT"]);
        assert_eq!(pf.template_name.as_deref(), Some("01PATTERN0001"));
        assert!(r.unknowns.is_empty());
        assert_eq!(r.stats.askalono_custom, 1);
        assert_eq!(r.stats.low_confidence, 0);
    }

    #[test]
    fn a_low_confidence_custom_hit_suggests_its_mapped_spdx_and_books_nothing() {
        let mut custom = TemplateStore::empty();
        custom.add("01PATTERN0002", MIT_TEMPLATE);
        let mut lookup = HashMap::new();
        lookup.insert("01PATTERN0002".to_string(), "MIT-custom".to_string());
        let r = scan_submissions(
            &[sub("LICENSE.partial", MIT_PARTIAL)],
            &empty(),
            &custom,
            &lookup,
            &HashSet::new(),
        );
        let pf = &r.per_file[0];
        assert_eq!(pf.source, DetectionSource::LowConfidence, "{pf:?}");
        assert!(pf.spdx.is_empty());
        assert_eq!(pf.low_confidence.as_ref().unwrap().spdx, "MIT-custom");
        assert_eq!(r.unknowns.len(), 1);
        assert_eq!(r.unknowns[0].suggested_spdx.as_deref(), Some("MIT-custom"));

        // Low in both tiers: the builtin template's suggestion stands.
        let both = scan_submissions(
            &[sub("LICENSE.partial", MIT_PARTIAL)],
            &builtin_with_mit(),
            &custom,
            &lookup,
            &HashSet::new(),
        );
        assert_eq!(both.per_file[0].source, DetectionSource::LowConfidence);
        assert_eq!(both.per_file[0].low_confidence.as_ref().unwrap().spdx, "MIT");
        assert_eq!(both.unknowns[0].suggested_spdx.as_deref(), Some("MIT"));
    }

    const GPL3_NOTICE: &[u8] = b"This program is free software: you can redistribute it \
and/or modify it under the terms of the GNU General Public License as published by the \
Free Software Foundation, either version 3 of the License, or (at your option) any later version.";

    // merge_reports must SUM every stats field. Distinct per-field values
    // make a `+= -> *=` mutation land on a wrong product and a `+= -> -=`
    // underflow-panic (usize), so each field assertion pins one mutant.
    #[test]
    fn merge_reports_sums_every_field() {
        let pf = PerFile {
            label: "x".into(),
            source: DetectionSource::NoMatch,
            spdx: vec![],
            score: None,
            low_confidence: None,
            template_name: None,
        };
        let u = Unknown {
            id: "id".into(),
            label: "x".into(),
            snippet: "s".into(),
            suggested_spdx: None,
            suggested_score: None,
        };
        let mut into = ScanReport {
            per_file: vec![],
            unknowns: vec![],
            stats: ScanStats {
                submitted: 1,
                spdx_tag: 2,
                spdx_tag_conflict: 3,
                gnu_notice: 4,
                standard_notice: 11,
                askalono_header: 13,
                manifest: 12,
                askalono_builtin: 5,
                askalono_custom: 6,
                askalono_contained: 7,
                low_confidence: 8,
                unknowns: 9,
                excluded: 10,
            },
        };
        let chunk = ScanReport {
            per_file: vec![pf],
            unknowns: vec![u],
            stats: ScanStats {
                submitted: 100,
                spdx_tag: 200,
                spdx_tag_conflict: 300,
                gnu_notice: 400,
                standard_notice: 1100,
                askalono_header: 1300,
                manifest: 1200,
                askalono_builtin: 500,
                askalono_custom: 600,
                askalono_contained: 700,
                low_confidence: 800,
                unknowns: 900,
                excluded: 1000,
            },
        };
        merge_reports(&mut into, chunk);
        assert_eq!(into.per_file.len(), 1);
        assert_eq!(into.unknowns.len(), 1);
        assert_eq!(into.stats.submitted, 101);
        assert_eq!(into.stats.spdx_tag, 202);
        assert_eq!(into.stats.spdx_tag_conflict, 303);
        assert_eq!(into.stats.gnu_notice, 404);
        assert_eq!(into.stats.standard_notice, 1111);
        assert_eq!(into.stats.askalono_header, 1313);
        assert_eq!(into.stats.manifest, 1212);
        assert_eq!(into.stats.askalono_builtin, 505);
        assert_eq!(into.stats.askalono_custom, 606);
        assert_eq!(into.stats.askalono_contained, 707);
        assert_eq!(into.stats.low_confidence, 808);
        assert_eq!(into.stats.unknowns, 909);
        assert_eq!(into.stats.excluded, 1010);
    }

    // scan_submissions tallies one GnuNotice per detected notice. `+= ->
    // *=` freezes the counter at 0; `+= -> -=` underflows.
    #[test]
    fn gnu_notice_files_are_counted() {
        let r = scan_submissions(
            &[sub("a.c", GPL3_NOTICE), sub("b.c", GPL3_NOTICE)],
            &empty(),
            &empty(),
            &no_lookup(),
            &HashSet::new(),
        );
        assert_eq!(r.stats.gnu_notice, 2);
        assert!(r.per_file.iter().all(|p| p.source == DetectionSource::GnuNotice));
    }

    // scan_one's exclusion gate is `!excluded.is_empty() && contains`.
    // A non-empty excluded set that does NOT carry this snippet must
    // leave the file an unknown; `&& -> ||` would wrongly exclude it.
    #[test]
    fn non_matching_excluded_set_does_not_suppress() {
        let mut excluded = HashSet::new();
        excluded.insert("some other file's snippet entirely".to_string());
        let r = scan_submissions(
            &[sub("mystery.dat", b"this file has no recognizable license at all")],
            &empty(),
            &empty(),
            &no_lookup(),
            &excluded,
        );
        assert_eq!(r.per_file[0].source, DetectionSource::NoMatch);
        assert_eq!(r.stats.unknowns, 1);
        assert_eq!(r.stats.excluded, 0);
    }

    // decode_submissions enforces the per-file cap with `>`, so exactly
    // MAX_FILE_BYTES is accepted; `> -> >=` would reject the boundary.
    #[test]
    fn decode_accepts_exactly_max_file_bytes() {
        use base64::Engine as _;
        let payload = vec![0u8; MAX_FILE_BYTES];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&payload);
        let arr = vec![serde_json::json!({ "label": "big", "bytes_base64": b64 })];
        let decoded = decode_submissions(&arr).expect("exactly MAX_FILE_BYTES must be accepted");
        assert_eq!(decoded[0].1.len(), MAX_FILE_BYTES);
    }

    // containment_candidate's small-file cap is 8 KiB and the size gate
    // is exclusive. A non-doc-named, grant-worded file of exactly 8 KiB
    // is eligible; `8 * 1024 -> 8 + 1024` and `> -> >=` both reject it.
    #[test]
    fn containment_small_file_cap_boundary() {
        let mut at_cap = b"permission is hereby granted ".to_vec();
        at_cap.resize(8 * 1024, b' ');
        assert!(containment_candidate(&sub("foo.c", &at_cap)));
        let mut mid = b"permission is hereby granted ".to_vec();
        mid.resize(4096, b' ');
        assert!(containment_candidate(&sub("foo.c", &mid)));
    }

    // header_block_end must track a multi-line /* */ header and stop at
    // the first code line. delete-! on the open-detect inverts the block
    // state and stops a line early.
    #[test]
    fn header_block_end_tracks_multiline_block() {
        let text = "/* line1\n   line2 */\nint main(){}\n";
        assert_eq!(header_block_end(text), Some(21));
    }

    // A one-line /* ... */ comment must NOT open a block; block_closes
    // returning false (the stubbed body) would swallow the next code line.
    #[test]
    fn header_block_end_one_line_block_then_code() {
        let text = "/* a one line comment */\nint main(){}\n";
        let expect = "/* a one line comment */\n".len();
        assert_eq!(header_block_end(text), Some(expect));
    }

    // block_closes_on_line searches for "*/" AFTER the opening "/*"
    // (i + 2). `i + 2 -> i * 2` only matters when "/*" is off column 0.
    #[test]
    fn block_closes_searches_after_the_open_marker() {
        assert!(block_closes_on_line("/* x */"));
        assert!(!block_closes_on_line("/* unterminated"));
        assert!(block_closes_on_line("aaaaa/*x*/yyyy"));
    }
}
