use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::{
    Capability, Deps, DirectoryEntry, Drops, Error, FileEntry, License, LicenseFileEntry, Manifest,
    Meta, MultiInstallable, Namespace, PackageHeader, PayloadRef, ProvideAttrs, RegularFile,
    Signature, SymlinkEntry, schema, spdx, validate,
};

pub(crate) fn parse(bytes: &[u8], rules: schema::Rules) -> Result<Manifest, Error> {
    // Before anything else: a newer schema may not parse as this one at all.
    let declared = schema::declared(bytes)?;
    rules.check_range(declared)?;
    let text = std::str::from_utf8(bytes).map_err(|_| Error::NotUtf8)?;
    let raw: RawManifest = toml::from_str(text)?;
    if declared == 1 && raw.schema.is_some() {
        return Err(Error::InvalidSchemaLine("`schema` must be the first line of the manifest".into()));
    }
    let m = raw.into_manifest()?;
    rules.check_declared(declared, &m)?;
    Ok(m)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    // Read off line 1 by `schema::declared`; any value here is accepted so a
    // misplaced declaration is reported as one, not as a type error.
    #[serde(default)]
    schema: Option<toml::Value>,
    package: RawPackage,
    payload: RawPayload,
    #[serde(default)]
    deps: RawDeps,
    #[serde(rename = "multi-installable", default)]
    multi_installable: RawMultiInstallable,
    #[serde(default)]
    drops: RawDrops,
    license: RawLicense,
    #[serde(default)]
    meta: RawMeta,
    #[serde(rename = "files", default)]
    files: Vec<RawFileEntry>,
    signature: RawSignature,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPackage {
    name: String,
    subpkg: String,
    version: String,
    release: u32,
    arch: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPayload {
    algorithm: String,
    sha256: String,
    size: u64,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawDeps {
    #[serde(default)]
    requires: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    provides: BTreeMap<String, BTreeMap<String, RawProvide>>,
    #[serde(default)]
    conflicts: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProvide {
    #[serde(default)]
    abi: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawMultiInstallable {
    #[serde(default)]
    enabled: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawDrops {
    #[serde(default)]
    sysusers: BTreeMap<String, String>,
    #[serde(default)]
    tmpfiles: BTreeMap<String, String>,
    #[serde(default)]
    preset: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLicense {
    spdx: String,
    #[serde(default)]
    files: Vec<RawLicenseFile>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawMeta {
    #[serde(default)]
    description: String,
    #[serde(default)]
    homepage: String,
    #[serde(default)]
    summary: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawLicenseFile {
    Detailed {
        #[serde(flatten)]
        inner: RawLicenseFileDetailed,
    },
    PathOnly(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLicenseFileDetailed {
    path: String,
    spdx: String,
}

#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum RawFileEntry {
    #[serde(rename = "regular")]
    Regular {
        path: String,
        mode: String,
        sha256: String,
        size: u64,
        #[serde(default)]
        uid: u32,
        #[serde(default)]
        gid: u32,
        #[serde(default)]
        build_id: Option<String>,
    },
    #[serde(rename = "symlink")]
    Symlink {
        path: String,
        target: String,
        #[serde(default)]
        uid: u32,
        #[serde(default)]
        gid: u32,
    },
    #[serde(rename = "directory")]
    Directory {
        path: String,
        mode: String,
        #[serde(default)]
        uid: u32,
        #[serde(default)]
        gid: u32,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignature {
    algorithm: String,
    public_key: String,
    value: String,
}

impl RawManifest {
    fn into_manifest(self) -> Result<Manifest, Error> {
        let package = self.package.into_typed()?;
        let payload = self.payload.into_typed()?;
        let deps = self.deps.into_typed()?;
        let multi_installable = MultiInstallable {
            enabled: self.multi_installable.enabled,
        };
        let drops = self.drops.into_typed();
        let license = self.license.into_typed()?;
        let meta = self.meta.into_typed()?;

        let mut files = Vec::with_capacity(self.files.len());
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for raw in self.files {
            let entry = raw.into_typed()?;
            if !seen.insert(entry.path().to_string()) {
                return Err(Error::DuplicateFile(entry.path().to_string()));
            }
            files.push(entry);
        }
        files.sort_by(|a, b| a.path().cmp(b.path()));

        let signature = self.signature.into_typed()?;

        Ok(Manifest {
            package,
            payload,
            deps,
            multi_installable,
            drops,
            license,
            meta,
            files,
            signature,
        })
    }
}

impl RawMeta {
    fn into_typed(self) -> Result<Meta, Error> {
        validate::check_meta_description(&self.description)?;
        validate::check_meta_homepage(&self.homepage)?;
        validate::check_meta_summary(&self.summary)?;
        Ok(Meta {
            description: self.description,
            homepage: self.homepage,
            summary: self.summary,
        })
    }
}

impl RawPackage {
    fn into_typed(self) -> Result<PackageHeader, Error> {
        validate::check_name("name", &self.name)?;
        validate::check_subpkg(&self.subpkg)?;
        validate::check_version(&self.version)?;
        validate::check_arch(&self.arch)?;
        Ok(PackageHeader {
            name: self.name,
            subpkg: self.subpkg,
            version: self.version,
            release: self.release,
            arch: self.arch,
        })
    }
}

impl RawPayload {
    fn into_typed(self) -> Result<PayloadRef, Error> {
        if self.algorithm != "tar.zst" {
            return Err(Error::UnsupportedPayloadAlgorithm(self.algorithm));
        }
        validate::check_sha256("payload.sha256", &self.sha256)?;
        Ok(PayloadRef {
            algorithm: self.algorithm,
            sha256: self.sha256,
            size: self.size,
        })
    }
}

impl RawDeps {
    fn into_typed(self) -> Result<Deps, Error> {
        Ok(Deps {
            requires: flatten(self.requires, "deps.requires", |c| c)?,
            provides: flatten(self.provides, "deps.provides", |a| ProvideAttrs { abi: a.abi })?,
            conflicts: flatten(self.conflicts, "deps.conflicts", |c| c)?,
        })
    }
}

fn flatten<V, W>(
    raw: BTreeMap<String, BTreeMap<String, V>>,
    context: &str,
    value: impl Fn(V) -> W,
) -> Result<BTreeMap<Capability, W>, Error> {
    let mut out = BTreeMap::new();
    for (ns, inner) in raw {
        let namespace = Namespace::new(ns)?;
        for (name, v) in inner {
            validate::check_capability_name(context, namespace.as_str(), &name)?;
            out.insert(Capability::new(namespace.clone(), name), value(v));
        }
    }
    Ok(out)
}

impl RawDrops {
    fn into_typed(self) -> Drops {
        Drops {
            sysusers: self.sysusers,
            tmpfiles: self.tmpfiles,
            preset: self.preset,
        }
    }
}

impl RawLicense {
    fn into_typed(self) -> Result<License, Error> {
        spdx::check(&self.spdx)?;
        let mut files = Vec::with_capacity(self.files.len());
        let mut seen = BTreeSet::new();
        for raw in self.files {
            let (path, spdx) = match raw {
                RawLicenseFile::Detailed { inner } => (inner.path, inner.spdx),
                RawLicenseFile::PathOnly(p) => (p, self.spdx.clone()),
            };
            validate::check_absolute_path(
                &format!("license.files[{path}].path"),
                &path,
            )?;
            spdx::check(&spdx).map_err(|e| match e {
                Error::InvalidPackageField { message, .. } => Error::InvalidPackageField {
                    field: "license.files.spdx",
                    message,
                },
                other => other,
            })?;
            if !seen.insert(path.clone()) {
                return Err(Error::DuplicateFile(path));
            }
            files.push(LicenseFileEntry { path, spdx });
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(License {
            spdx: self.spdx,
            files,
        })
    }
}

impl RawFileEntry {
    fn into_typed(self) -> Result<FileEntry, Error> {
        match self {
            RawFileEntry::Regular {
                path,
                mode,
                sha256,
                size,
                uid,
                gid,
                build_id,
            } => {
                validate::check_absolute_path(&format!("files[{path}].path"), &path)?;
                let mode_n = validate::parse_mode(&format!("files[{path}].mode"), &mode)?;
                validate::check_sha256(&format!("files[{path}].sha256"), &sha256)?;
                if let Some(id) = &build_id {
                    validate::check_build_id(&format!("files[{path}].build_id"), id)?;
                }
                Ok(FileEntry::Regular(RegularFile {
                    path,
                    mode: mode_n,
                    sha256,
                    size,
                    uid,
                    gid,
                    build_id,
                }))
            }
            RawFileEntry::Symlink {
                path,
                target,
                uid,
                gid,
            } => {
                validate::check_absolute_path(&format!("files[{path}].path"), &path)?;
                validate::check_symlink_target(&format!("files[{path}].target"), &target)?;
                Ok(FileEntry::Symlink(SymlinkEntry {
                    path,
                    target,
                    uid,
                    gid,
                }))
            }
            RawFileEntry::Directory {
                path,
                mode,
                uid,
                gid,
            } => {
                // "/" is the install root itself, which a filesystem package owns.
                if path != "/" {
                    validate::check_absolute_path(&format!("files[{path}].path"), &path)?;
                }
                let mode_n = validate::parse_mode(&format!("files[{path}].mode"), &mode)?;
                Ok(FileEntry::Directory(DirectoryEntry {
                    path,
                    mode: mode_n,
                    uid,
                    gid,
                }))
            }
        }
    }
}

impl RawSignature {
    fn into_typed(self) -> Result<Signature, Error> {
        let (pub_len, val_len) = match self.algorithm.as_str() {
            "ed25519" => (64usize, 128usize),
            _ => return Err(Error::UnsupportedSignatureAlgorithm(self.algorithm)),
        };
        validate::check_signature_hex(&self.algorithm, "public_key", &self.public_key, pub_len)?;
        validate::check_signature_hex(&self.algorithm, "value", &self.value, val_len)?;
        Ok(Signature {
            algorithm: self.algorithm,
            public_key: self.public_key,
            value: self.value,
        })
    }
}
