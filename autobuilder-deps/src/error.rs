use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("not implemented")]
    NotImplemented,

    #[error("read {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("parse {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: toml::de::Error,
    },

    #[error("registry.toml missing at {path}")]
    RegistryMissing { path: String },

    #[error("registry recipe {name} declared at {path} but directory missing")]
    RecipeMissing { name: String, path: String },

    #[error("recipe.toml missing at {path}")]
    RecipeTomlMissing { path: String },

    #[error("recipe {name}: license_hint is required (empty or absent in {path})")]
    LicenseHintMissing { name: String, path: String },

    #[error("recipe {name}: registry has `require_pins = true` but the `{field}` pin is absent")]
    PinRequired { name: String, field: &'static str },

    #[error(
        "registry recipe {name}: registry.toml version pin {registry} != recipe.toml version {sources}"
    )]
    VersionMismatch {
        name: String,
        registry: String,
        sources: String,
    },

    #[error(
        "registry recipe {name}: registry.toml sha256 pin {registry} != recipe.toml primary [[source]].sha256 {sources}"
    )]
    Sha256Mismatch {
        name: String,
        registry: String,
        sources: String,
    },

    #[error("registry recipe {name} listed twice in registry.toml")]
    RecipeDuplicate { name: String },

    #[error("recipe {recipe} build_dep references unknown recipe {dep}")]
    UnknownDep { recipe: String, dep: String },

    #[error("recipe {name} not in registry")]
    RecipeUnknown { name: String },

    #[error("build_deps cycle: {chain}")]
    Cycle { chain: String },

    #[error("recipe {recipe}: stage_max {max} < stage_min {min}")]
    StageInversion {
        recipe: String,
        min: String,
        max: String,
    },

    #[error(
        "recipe {recipe} is built at {stage} but depends on {dep}, which only builds at {dep_min}..={dep_max}"
    )]
    StageIncompatible {
        recipe: String,
        stage: String,
        dep: String,
        dep_min: String,
        dep_max: String,
    },

    #[error("recipe {recipe}: unknown stage value {value}")]
    StageUnknown { recipe: String, value: String },

    #[error(
        "registry's required_in_closure names {required}, but that recipe is not in the registry"
    )]
    RequiredInClosureNotInRegistry { required: String },

    #[error(
        "registry requires {required} in every non-stage-0 recipe's build_deps closure; missing in: {offenders}"
    )]
    RequiredInClosureMissing {
        required: String,
        offenders: String,
    },

    #[error(
        "registry is not closed under its build-time closure: {count} escape(s): {escapes}"
    )]
    ClosureEscape { count: usize, escapes: String },

    #[error("set file {path}: {source}")]
    SetFile {
        path: String,
        #[source]
        source: pkg_set::Error,
    },

    #[error("set reference cycle: {detail}")]
    SetCycle { detail: String },

    #[error("set {name} is defined by both {first} and {second}")]
    DuplicateSetName {
        name: String,
        first: String,
        second: String,
    },

    #[error("set name {name} collides with a recipe name in the registry")]
    SetNameCollision { name: String },

    #[error(transparent)]
    Core(#[from] autobuilder_core::Error),
}
