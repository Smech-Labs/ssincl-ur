use crate::types::{JobId, RecipeName, RegistryName, StageRepoName};

/// API path prefix. All endpoints in v1 live under this.
pub const API_V1: &str = "/api/v1";

pub fn jobs() -> String {
    format!("{API_V1}/jobs")
}

pub fn job(id: &JobId) -> String {
    format!("{API_V1}/jobs/{}", id.as_str())
}

pub fn job_log(id: &JobId) -> String {
    format!("{API_V1}/jobs/{}/log", id.as_str())
}

pub fn job_events(id: &JobId) -> String {
    format!("{API_V1}/jobs/{}/events", id.as_str())
}

pub fn registries() -> String {
    format!("{API_V1}/registries")
}

pub fn registry_order(name: &RegistryName) -> String {
    format!("{API_V1}/registries/{}/order", name.as_str())
}

pub fn registry_refresh(name: &RegistryName) -> String {
    format!("{API_V1}/registries/{}/refresh", name.as_str())
}

pub fn registry_recipes(name: &RegistryName) -> String {
    format!("{API_V1}/registries/{}/recipes", name.as_str())
}

pub fn registry_recipe(registry: &RegistryName, recipe: &RecipeName) -> String {
    format!(
        "{API_V1}/registries/{}/recipes/{}",
        registry.as_str(),
        recipe.as_str()
    )
}

pub fn stage_repo_index(name: &StageRepoName) -> String {
    format!("{API_V1}/stage-repo/{}/index", name.as_str())
}

pub fn stage_repo_runs(name: &StageRepoName) -> String {
    format!("{API_V1}/stage-repo/{}/runs", name.as_str())
}

pub fn audit() -> String {
    format!("{API_V1}/audit")
}

/// Cheap diffstat between two cached source tarballs (`old`, `new`
/// shas as query params). Always-rendered review surface.
pub fn source_diff_stat() -> String {
    format!("{API_V1}/source-diff/stat")
}

/// On-demand unified diff for one `path` between two cached source
/// tarballs (`old`, `new`, `path` as query params).
pub fn source_diff_file() -> String {
    format!("{API_V1}/source-diff/file")
}
