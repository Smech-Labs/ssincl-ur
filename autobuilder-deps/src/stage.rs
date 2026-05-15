use std::fmt;
use std::str::FromStr;

use crate::Error;

/// Bootstrap-chain stage pin. Recipes may declare `stage_min` and/or
/// `stage_max` in their `overrides.toml [stage]` table. Stages are
/// totally ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    Stage0,
    Stage1,
    Stage2,
    Native,
}

impl Stage {
    pub const MIN_DEFAULT: Stage = Stage::Stage0;
    pub const MAX_DEFAULT: Stage = Stage::Native;
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Stage::Stage0 => "stage0",
            Stage::Stage1 => "stage1",
            Stage::Stage2 => "stage2",
            Stage::Native => "native",
        };
        f.write_str(s)
    }
}

impl FromStr for Stage {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "stage0" => Ok(Stage::Stage0),
            "stage1" => Ok(Stage::Stage1),
            "stage2" => Ok(Stage::Stage2),
            "native" => Ok(Stage::Native),
            other => Err(Error::StageUnknown {
                recipe: String::new(),
                value: other.to_string(),
            }),
        }
    }
}
