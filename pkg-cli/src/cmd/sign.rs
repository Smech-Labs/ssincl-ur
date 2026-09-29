use pkg_format::Signature as ManifestSig;

use crate::cli::SignArgs;
use crate::cmd::{Ctx, Error};
use crate::common::repo;

pub fn run(ctx: &Ctx, args: SignArgs) -> Result<(), Error> {
    let privkey = super::keygen::read_key(&args.key)?;
    let pubkey = privkey.public_key();

    let mut manifest = repo::read_manifest(&args.manifest)?;
    manifest.signature = ManifestSig {
        algorithm: pkg_sign::ALGORITHM.into(),
        public_key: pkg_sign::encode_pubkey(&pubkey),
        value: String::new(),
    };
    let sig = pkg_sign::sign(&privkey, &manifest);
    manifest.signature.value = sig.to_hex();

    let canonical = pkg_format::canonical_bytes(&manifest);
    let tmp = args.manifest.with_extension("toml.tmp");
    std::fs::write(&tmp, &canonical).map_err(|e| Error::Io {
        path: tmp.clone(),
        source: e,
    })?;
    std::fs::rename(&tmp, &args.manifest).map_err(|e| Error::Io {
        path: args.manifest.clone(),
        source: e,
    })?;

    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "manifest": args.manifest.display().to_string(),
            "public_key": pkg_sign::encode_pubkey(&pubkey),
            "signature": sig.to_hex(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!("signed {} with {}", args.manifest.display(), pkg_sign::encode_pubkey(&pubkey));
    }
    Ok(())
}
