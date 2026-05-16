use autobuilder_api::{BuildMode, RecipeName, RegistryName, RunId, Trigger};
use serde::{Deserialize, Serialize};

use crate::Error;

/// Request submitted to the scheduler to start a new run.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct DispatchRequest {
    pub registry: RegistryName,
    /// If `None`, dispatch the registry's full closure. If `Some`,
    /// dispatch the build-time closure rooted at this recipe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe: Option<RecipeName>,
    pub mode: BuildMode,
    pub trigger: Trigger,
}

/// Scheduler trait. The concrete implementation consumes
/// [`autobuilder_deps::BuildOrder`], persists a [`Run`] and per-recipe
/// [`Job`] rows, walks layers, and spawns worker subprocesses for
/// each.
///
/// Scaffold: every method returns [`Error::NotImplemented`].
pub trait Scheduler: Send + Sync {
    fn dispatch_run(&self, req: DispatchRequest) -> Result<RunId, Error>;
    fn cancel_run(&self, id: &RunId) -> Result<(), Error>;
}
