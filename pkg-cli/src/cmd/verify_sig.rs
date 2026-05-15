use pkg_sign::{Signature, decode_pubkey};

use crate::cli::VerifySigArgs;
use crate::cmd::{Ctx, Error};
use crate::common::repo;

pub fn run(ctx: &Ctx, args: VerifySigArgs) -> Result<(), Error> {
    let manifest = repo::read_manifest(&args.manifest)?;
    let pubkey = decode_pubkey(&manifest.signature.public_key)
        .map_err(|e| Error::Sign(format!("decode public_key: {}", e)))?;
    let sig = Signature::from_hex(&manifest.signature.value)
        .map_err(|e| Error::Sign(format!("decode signature: {}", e)))?;
    pkg_sign::verify(&pubkey, &manifest, &sig).map_err(|e| Error::Sign(e.to_string()))?;
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "manifest": args.manifest.display().to_string(),
            "public_key": manifest.signature.public_key,
            "valid": true,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!("signature valid: {} (pubkey {})", args.manifest.display(), manifest.signature.public_key);
    }
    Ok(())
}
