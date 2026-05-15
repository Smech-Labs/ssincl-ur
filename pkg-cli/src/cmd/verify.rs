use crate::cli::VerifyArgs;
use crate::cmd::{Ctx, Error};

pub fn run(_ctx: &Ctx, _args: VerifyArgs) -> Result<(), Error> {
    Err(Error::NotImplemented(
        "pkg verify -- on-disk content reverification is not yet exposed by any library; \
         tracked under pkg-state / pkg-gc future work",
    ))
}
