use autobuilder_patch::PatchStage;
use serde::Deserialize;
use serde::de::value::{Error as ValueError, StrDeserializer};

fn stage(s: &str) -> Result<PatchStage, ValueError> {
    PatchStage::deserialize(StrDeserializer::<ValueError>::new(s))
}

#[test]
fn all_three_stages_parse() {
    assert_eq!(stage("pre-probe").unwrap(), PatchStage::PreProbe);
    assert_eq!(stage("build").unwrap(), PatchStage::Build);
    assert_eq!(stage("post-build").unwrap(), PatchStage::PostBuild);
}

#[test]
fn unknown_stage_value_rejected() {
    assert!(stage("ferment").is_err());
    assert!(stage("pre_probe").is_err());
}

#[test]
fn default_patch_stage_is_build() {
    assert_eq!(PatchStage::default(), PatchStage::Build);
}
