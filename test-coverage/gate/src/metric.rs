use crate::error::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Metric {
    Region,
    Line,
    Function,
    Branch,
}

impl Metric {
    pub fn as_str(self) -> &'static str {
        match self {
            Metric::Region => "region",
            Metric::Line => "line",
            Metric::Function => "function",
            Metric::Branch => "branch",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "region" => Ok(Metric::Region),
            "line" => Ok(Metric::Line),
            "function" => Ok(Metric::Function),
            "branch" => Ok(Metric::Branch),
            other => Err(Error::ConfigInvalid(format!(
                "unknown metric '{other}' (expected one of: region, line, function, branch)"
            ))),
        }
    }
}
