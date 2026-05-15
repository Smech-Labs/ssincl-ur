use crate::cli::InfoArgs;
use crate::cmd::{Ctx, Error};
use crate::common::repo;

pub fn run(ctx: &Ctx, args: InfoArgs) -> Result<(), Error> {
    let m = repo::read_manifest(&args.manifest)?;
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "name":    m.package.name,
            "subpkg":  m.package.subpkg,
            "version": m.package.version,
            "release": m.package.release,
            "arch":    m.package.arch,
            "payload": {
                "algorithm": m.payload.algorithm,
                "sha256":    m.payload.sha256,
                "size":      m.payload.size,
            },
            "license":     m.license.spdx,
            "file_count":  m.files.len(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    println!("{}/{} {}-{} {}", m.package.name, m.package.subpkg, m.package.version, m.package.release, m.package.arch);
    println!("payload:  {} ({} bytes, {})", m.payload.sha256, m.payload.size, m.payload.algorithm);
    println!("license:  {}", m.license.spdx);
    println!("files:    {}", m.files.len());
    Ok(())
}
