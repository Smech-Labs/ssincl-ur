use std::fs;
use std::path::PathBuf;

use autobuilder_patch::{Error, PatchStage, parse_series};

fn series_in(dir: &std::path::Path, body: &str) -> PathBuf {
    let p = dir.join("series.toml");
    fs::write(&p, body).unwrap();
    p
}

#[test]
fn defaults_stage_build_and_strip_one() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(
        dir.path(),
        r#"
[[patch]]
file = "0001-foo.patch"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    assert_eq!(parsed.patches.len(), 1);
    assert_eq!(parsed.patches[0].stage, PatchStage::Build);
    assert_eq!(parsed.patches[0].strip, 1);
    assert_eq!(parsed.patches[0].file, dir.path().join("0001-foo.patch"));
}

#[test]
fn empty_series_file_parses_to_no_patches() {
    // An empty series file means "no patches" -- e.g. the empty scaffold
    // `designer redo` drops into a candidate dir. Must not error.
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(dir.path(), "");
    let parsed = parse_series(&series).unwrap();
    assert!(parsed.patches.is_empty());
}

#[test]
fn whitespace_only_series_parses_to_no_patches() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(dir.path(), "\n  \n# a comment\n");
    let parsed = parse_series(&series).unwrap();
    assert!(parsed.patches.is_empty());
}

#[test]
fn all_three_stages_parse() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(
        dir.path(),
        r#"
[[patch]]
file = "a.patch"
stage = "pre-probe"

[[patch]]
file = "b.patch"
stage = "build"

[[patch]]
file = "c.patch"
stage = "post-build"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    assert_eq!(parsed.patches[0].stage, PatchStage::PreProbe);
    assert_eq!(parsed.patches[1].stage, PatchStage::Build);
    assert_eq!(parsed.patches[2].stage, PatchStage::PostBuild);
}

#[test]
fn absolute_patch_path_left_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(
        dir.path(),
        r#"
[[patch]]
file = "/absolute/0001.patch"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    assert_eq!(parsed.patches[0].file, PathBuf::from("/absolute/0001.patch"));
}

#[test]
fn relative_patch_path_resolves_against_series_parent() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(
        dir.path(),
        r#"
[[patch]]
file = "sub/0001.patch"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    assert_eq!(parsed.patches[0].file, dir.path().join("sub/0001.patch"));
}

#[test]
fn missing_series_file_is_read_error() {
    let path = PathBuf::from("/no/such/dir/series.toml");
    let err = parse_series(&path).unwrap_err();
    assert!(matches!(err, Error::Read { .. }));
    let msg = err.to_string();
    assert!(msg.contains("series.toml"));
}

#[test]
fn invalid_toml_is_parse_error_naming_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(dir.path(), "this is = not = valid");
    let err = parse_series(&series).unwrap_err();
    assert!(matches!(err, Error::Parse { .. }));
    assert!(err.to_string().contains("series.toml"));
}

#[test]
fn empty_patch_table_is_ok() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(dir.path(), "patch = []");
    let parsed = parse_series(&series).unwrap();
    assert_eq!(parsed.patches.len(), 0);
}

#[test]
fn explicit_strip_value_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(
        dir.path(),
        r#"
[[patch]]
file = "x.patch"
strip = 3
"#,
    );
    let parsed = parse_series(&series).unwrap();
    assert_eq!(parsed.patches[0].strip, 3);
}

#[test]
fn strip_zero_is_legal() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(
        dir.path(),
        r#"
[[patch]]
file = "x.patch"
strip = 0
"#,
    );
    let parsed = parse_series(&series).unwrap();
    assert_eq!(parsed.patches[0].strip, 0);
}

#[test]
fn unknown_stage_value_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(
        dir.path(),
        r#"
[[patch]]
file = "x.patch"
stage = "ferment"
"#,
    );
    let err = parse_series(&series).unwrap_err();
    assert!(matches!(err, Error::Parse { .. }));
}

#[test]
fn default_patch_stage_is_build() {
    assert_eq!(PatchStage::default(), PatchStage::Build);
}

#[test]
fn series_round_trips_through_toml() {
    // The struct is Serialize as well as Deserialize -- emit a series,
    // re-parse, expect the same patches.
    let dir = tempfile::tempdir().unwrap();
    let original = autobuilder_patch::PatchSeries {
        patches: vec![
            autobuilder_patch::PatchEntry {
                file: dir.path().join("a.patch"),
                stage: PatchStage::PreProbe,
                strip: 1,
            },
            autobuilder_patch::PatchEntry {
                file: dir.path().join("b.patch"),
                stage: PatchStage::PostBuild,
                strip: 2,
            },
        ],
    };
    let emitted = toml::to_string(&original).unwrap();
    // Parse the emitted text back; absolute file paths survive resolution.
    let series_path = dir.path().join("emitted.toml");
    fs::write(&series_path, &emitted).unwrap();
    let reparsed = parse_series(&series_path).unwrap();
    assert_eq!(reparsed, original);
}

#[test]
fn legacy_patches_key_is_parse_error() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(
        dir.path(),
        r#"
[[patches]]
file = "0001-foo.patch"
"#,
    );
    let err = parse_series(&series).unwrap_err();
    assert!(matches!(err, Error::Parse { .. }));
    assert!(err.to_string().contains("patches"));
}

#[test]
fn unknown_entry_key_is_parse_error() {
    let dir = tempfile::tempdir().unwrap();
    let series = series_in(
        dir.path(),
        r#"
[[patch]]
file = "0001-foo.patch"
strp = 2
"#,
    );
    let err = parse_series(&series).unwrap_err();
    assert!(matches!(err, Error::Parse { .. }));
}
