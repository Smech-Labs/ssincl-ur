//! Image layout -> OCI runtime bundle (`config.json` + `rootfs/`), so a
//! composed image can run under crun; a local check, not a registry client.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::Error;

/// How the generated `config.json` should be shaped.
#[derive(Debug, Clone)]
pub struct BundleSpec {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub hostname: String,
    pub terminal: bool,
    /// Map the invoking uid/gid to 0 in a user namespace; off expects root.
    pub rootless: bool,
}

impl Default for BundleSpec {
    fn default() -> Self {
        BundleSpec {
            args: vec!["/bin/bash".into()],
            env: vec![
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin".into(),
                "TERM=xterm".into(),
            ],
            cwd: "/".into(),
            hostname: "ur-container".into(),
            terminal: true,
            rootless: true,
        }
    }
}

/// Unpack layer `layer_digest` of the image at `image_root` into a runtime
/// bundle at `bundle`; see [`crate::read_layer_digest`].
pub fn unpack(
    image_root: &Path,
    layer_digest: &str,
    bundle: &Path,
    spec: &BundleSpec,
) -> Result<PathBuf, Error> {
    let layer = crate::image::blob_path(image_root, layer_digest)?;
    let actual = crate::layer::digest_of_file(&layer)?.digest;
    if actual != layer_digest {
        return Err(Error::DigestMismatch {
            path: layer,
            expected: layer_digest.into(),
            actual,
        });
    }
    let rootfs = bundle.join("rootfs");
    std::fs::create_dir_all(&rootfs).map_err(|e| Error::io(&rootfs, e))?;
    extract(&layer, &rootfs)?;

    let config = runtime_config(spec)?;
    let dest = bundle.join("config.json");
    let bytes = serde_json::to_vec_pretty(&config).map_err(|e| Error::json("runtime config", e))?;
    std::fs::write(&dest, &bytes).map_err(|e| Error::io(&dest, e))?;
    Ok(bundle.to_path_buf())
}

/// `tar::Archive::unpack`, entry by entry so a failure names the entry.
fn extract(layer: &Path, rootfs: &Path) -> Result<(), Error> {
    let file = std::fs::File::open(layer).map_err(|e| Error::io(layer, e))?;
    let decoder = zstd::stream::read::Decoder::new(file).map_err(|e| Error::io(layer, e))?;
    let mut archive = tar::Archive::new(decoder);
    archive.set_preserve_permissions(true);
    archive.set_overwrite(true);
    let rootfs = &rootfs.canonicalize().map_err(|e| Error::io(rootfs, e))?;
    let mut directories = Vec::new();
    for entry in archive.entries().map_err(|e| Error::io(layer, e))? {
        let mut entry = entry.map_err(|e| Error::io(layer, e))?;
        if entry.header().entry_type() == tar::EntryType::Directory {
            directories.push(entry);
        } else {
            unpack_entry(&mut entry, rootfs)?;
        }
    }
    // Deepest first, as tar does, so a read-only parent is applied last.
    directories.sort_by(|a, b| b.path_bytes().cmp(&a.path_bytes()));
    for mut dir in directories {
        unpack_entry(&mut dir, rootfs)?;
    }
    Ok(())
}

fn unpack_entry<R: std::io::Read>(entry: &mut tar::Entry<'_, R>, rootfs: &Path) -> Result<(), Error> {
    let at = rootfs.join(String::from_utf8_lossy(&entry.path_bytes()).as_ref());
    entry.unpack_in(rootfs).map(|_| ()).map_err(|e| Error::io(at, e))
}

fn runtime_config(spec: &BundleSpec) -> Result<RuntimeSpec, Error> {
    let (uid, gid) = invoking_ids()?;
    let mut namespaces = vec![
        Namespace::of("pid"),
        Namespace::of("ipc"),
        Namespace::of("uts"),
        Namespace::of("mount"),
    ];
    let (uid_map, gid_map) = if spec.rootless {
        namespaces.push(Namespace::of("user"));
        (
            vec![IdMapping {
                container_id: 0,
                host_id: uid,
                size: 1,
            }],
            vec![IdMapping {
                container_id: 0,
                host_id: gid,
                size: 1,
            }],
        )
    } else {
        (vec![], vec![])
    };

    Ok(RuntimeSpec {
        oci_version: "1.0.2".into(),
        process: Process {
            terminal: spec.terminal,
            user: User { uid: 0, gid: 0 },
            args: spec.args.clone(),
            env: spec.env.clone(),
            cwd: spec.cwd.clone(),
            no_new_privileges: true,
        },
        root: Root {
            path: "rootfs".into(),
            readonly: false,
        },
        hostname: spec.hostname.clone(),
        mounts: default_mounts(),
        linux: Linux {
            namespaces,
            uid_mappings: uid_map,
            gid_mappings: gid_map,
        },
    })
}

/// The invoking uid/gid, from the owner of `/proc/self` rather than via libc.
fn invoking_ids() -> Result<(u32, u32), Error> {
    use std::os::unix::fs::MetadataExt;
    let p = Path::new("/proc/self");
    let meta = std::fs::metadata(p).map_err(|e| Error::io(p, e))?;
    Ok((meta.uid(), meta.gid()))
}

fn default_mounts() -> Vec<Mount> {
    vec![
        Mount::new("/proc", "proc", "proc", &[]),
        Mount::new(
            "/dev",
            "tmpfs",
            "tmpfs",
            &["nosuid", "strictatime", "mode=755", "size=65536k"],
        ),
        Mount::new(
            "/dev/pts",
            "devpts",
            "devpts",
            &[
                "nosuid",
                "noexec",
                "newinstance",
                "ptmxmode=0666",
                "mode=0620",
            ],
        ),
        Mount::new(
            "/dev/shm",
            "tmpfs",
            "shm",
            &["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"],
        ),
        Mount::new(
            "/sys",
            "sysfs",
            "sysfs",
            &["nosuid", "noexec", "nodev", "ro"],
        ),
        Mount::new(
            "/run",
            "tmpfs",
            "tmpfs",
            &["nosuid", "nodev", "mode=755", "size=65536k"],
        ),
    ]
}

#[derive(Debug, Serialize)]
struct RuntimeSpec {
    #[serde(rename = "ociVersion")]
    oci_version: String,
    process: Process,
    root: Root,
    hostname: String,
    mounts: Vec<Mount>,
    linux: Linux,
}

#[derive(Debug, Serialize)]
struct Process {
    terminal: bool,
    user: User,
    args: Vec<String>,
    env: Vec<String>,
    cwd: String,
    #[serde(rename = "noNewPrivileges")]
    no_new_privileges: bool,
}

#[derive(Debug, Serialize)]
struct User {
    uid: u32,
    gid: u32,
}

#[derive(Debug, Serialize)]
struct Root {
    path: String,
    readonly: bool,
}

#[derive(Debug, Serialize)]
struct Mount {
    destination: String,
    #[serde(rename = "type")]
    kind: String,
    source: String,
    options: Vec<String>,
}

impl Mount {
    fn new(destination: &str, kind: &str, source: &str, options: &[&str]) -> Mount {
        Mount {
            destination: destination.into(),
            kind: kind.into(),
            source: source.into(),
            options: options.iter().map(|o| (*o).to_string()).collect(),
        }
    }
}

#[derive(Debug, Serialize)]
struct Linux {
    namespaces: Vec<Namespace>,
    #[serde(rename = "uidMappings", skip_serializing_if = "Vec::is_empty")]
    uid_mappings: Vec<IdMapping>,
    #[serde(rename = "gidMappings", skip_serializing_if = "Vec::is_empty")]
    gid_mappings: Vec<IdMapping>,
}

#[derive(Debug, Serialize)]
struct Namespace {
    #[serde(rename = "type")]
    kind: String,
}

impl Namespace {
    fn of(kind: &str) -> Namespace {
        Namespace { kind: kind.into() }
    }
}

#[derive(Debug, Serialize)]
struct IdMapping {
    #[serde(rename = "containerID")]
    container_id: u32,
    #[serde(rename = "hostID")]
    host_id: u32,
    size: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rootless_config_maps_the_invoking_user_to_root_in_a_user_namespace() {
        let cfg = runtime_config(&BundleSpec::default()).unwrap();
        assert!(cfg.linux.namespaces.iter().any(|n| n.kind == "user"));
        let (uid, _) = invoking_ids().unwrap();
        assert_eq!(cfg.linux.uid_mappings[0].host_id, uid);
        assert_eq!(cfg.linux.uid_mappings[0].container_id, 0);
    }

    #[test]
    fn privileged_config_has_no_user_namespace_and_no_mappings() {
        let spec = BundleSpec {
            rootless: false,
            ..BundleSpec::default()
        };
        let cfg = runtime_config(&spec).unwrap();
        assert!(!cfg.linux.namespaces.iter().any(|n| n.kind == "user"));
        assert!(cfg.linux.uid_mappings.is_empty());
    }
}
