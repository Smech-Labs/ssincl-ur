//! Turn a composed image plus a composition's seed into a libvirt domain you
//! can keep.
//!
//! `pkg compose` produces an artifact; the cloud_seed test proves it
//! provisions and then throws the guest away. Neither leaves anything to log
//! into. This does: it builds the seed volume from the composition's committed
//! `seed/` documents, gives the instance its own copy of the disk, and defines
//! a domain with both consoles wired up.
//!
//! ```text
//! cargo run -p test-vm --bin urlinux-vm -- \
//!     --composition composition/generic-cloud \
//!     --image /var/tmp/generic-cloud.qcow2
//!
//! virsh --connect qemu:///system start urlinux-cloud
//! virsh --connect qemu:///system console urlinux-cloud   # serial
//! virt-viewer --connect qemu:///system urlinux-cloud     # graphical
//! ```
//!
//! The instance disk is a copy, never the composed artifact: a running guest
//! writes to it, and what was composed has to stay what was composed. An
//! existing instance disk is left alone unless `--replace-disk` says otherwise
//! -- overwriting it destroys whatever the guest has done since it was created,
//! which is not something to do as a side effect of re-running a command.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use test_vm::libvirt::{domain_xml, DomainSpec, Identity};
use test_vm::{Layout, Seed};

const CONNECT: &str = "qemu:///system";
/// Under /var/tmp because that is where libvirt's qemu can read from without a
/// relabel dance, and it survives a reboot.
const VM_ROOT: &str = "/var/tmp/urlinux-vm";
/// Where the rootless nginx serving /data/repo listens.
const REPO_PORT: u16 = 8082;
/// The libvirt network the domain attaches to. Named once because the guest's
/// repository URL is derived from this same network's gateway: attach to one
/// network and point the seed at another and the instance configures
/// repositories it cannot reach.
const NETWORK: &str = "default";

struct Args {
    composition: PathBuf,
    image: PathBuf,
    name: Option<String>,
    ssh_key: PathBuf,
    repo_base_url: Option<String>,
    layout: Layout,
    memory_mib: u32,
    vcpus: u32,
    replace_disk: bool,
    dry_run: bool,
}

const USAGE: &str = "\
urlinux-vm -- define a libvirt domain from a composed image and its seed

    --composition <dir>   Composition directory holding seed/ (required)
    --image <qcow2>       Composed image to instantiate (required)
    --name <name>         Domain name (default: the composition directory name)
    --ssh-key <path>      Public key for the seeded account
                          (default: ~/.ssh/id_ed25519.pub)
    --repo-base-url <url> Where the guest reaches the repo server
                          (default: http://<network gateway>:8082)
    --layout <nocloud|openstack>   Seed layout (default: nocloud)
    --memory-mib <n>      Guest memory (default: 2048)
    --vcpus <n>           Guest cpus (default: 2)
    --replace-disk        Overwrite an existing instance disk. DESTROYS the
                          guest's current state.
    --dry-run             Print the domain XML; define nothing
";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("urlinux-vm: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;

    let seed_dir = args.composition.join("seed");
    let name = match &args.name {
        Some(n) => n.clone(),
        None => args
            .composition
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("--composition has no directory name; pass --name")?
            .to_string(),
    };

    let pubkey = std::fs::read_to_string(&args.ssh_key)
        .map_err(|e| format!("{}: {e}", args.ssh_key.display()))?
        .trim()
        .to_string();
    let mut seed = Seed::from_dir(&seed_dir, args.layout).map_err(|e| e.to_string())?;
    if !seed.substitute_ssh_key(&pubkey) {
        // Not fatal -- a seed may legitimately carry a literal key -- but said
        // out loud, because the alternative reading is a guest nobody can log
        // into and no explanation why.
        eprintln!(
            "note: no {} in {}; the seed's own keys are used as written",
            test_vm::seed::SSH_KEY_PLACEHOLDER,
            seed_dir.display()
        );
    }

    let repo_url = match &args.repo_base_url {
        Some(u) => u.clone(),
        None => repo_base_url(NETWORK)?,
    };
    if seed.substitute_repo_base_url(&repo_url) {
        eprintln!("repos: {repo_url}");
    }

    let dir = PathBuf::from(VM_ROOT).join(&name);
    let disk = dir.join("disk.qcow2");
    let seed_iso = dir.join("seed.iso");

    let mut spec = DomainSpec::new(&name, &disk);
    spec.network = NETWORK.to_string();
    spec.seed_iso = Some(seed_iso.clone());
    spec.memory_mib = args.memory_mib;
    spec.vcpus = args.vcpus;
    // Redefining keeps the identity libvirt already allocated. Without the
    // uuid, define refuses the name outright; without the MAC, the guest lands
    // on a new DHCP lease and the address someone had in their shell history
    // stops working.
    spec.identity = existing_identity(&name);
    let xml = domain_xml(&spec);

    if args.dry_run {
        print!("{xml}");
        return Ok(());
    }

    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;

    if disk.exists() && !args.replace_disk {
        return Err(format!(
            "{} already exists; the guest's state lives there. Pass \
             --replace-disk to overwrite it, or --name for a second VM.",
            disk.display()
        ));
    }
    copy_image(&args.image, &disk)?;
    replace(&seed_iso)?;
    seed.write_iso(&seed_iso).map_err(|e| e.to_string())?;
    println!("disk: {}", disk.display());
    println!("seed: {} ({})", seed_iso.display(), args.layout.label());

    define(&name, &xml, &dir)?;
    println!("defined domain {name} on {CONNECT}");
    println!("  start:    virsh --connect {CONNECT} start {name}");
    println!("  serial:   virsh --connect {CONNECT} console {name}");
    println!("  graphical: virt-viewer --connect {CONNECT} {name}");
    Ok(())
}

/// Unlink a file we are about to replace.
///
/// Not tidiness. libvirt takes dynamic ownership of everything a domain uses
/// and does not always hand it back -- a started-then-stopped VM leaves its
/// seed ISO owned by `qemu`, and rewriting it in place then fails with
/// EACCES halfway through a rebuild. Removing the name first sidesteps the
/// question: the directory is ours even when the files in it are not.
fn replace(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Reflink where the filesystem can, a full copy where it cannot. `cp` rather
/// than `std::fs::copy` for exactly that: a 4 GiB image that shares extents
/// with the artifact costs nothing to make.
fn copy_image(src: &Path, dest: &Path) -> Result<(), String> {
    if !src.exists() {
        return Err(format!("{}: no such image", src.display()));
    }
    replace(dest)?;
    let status = Command::new("cp")
        .arg("--reflink=auto")
        .arg(src)
        .arg(dest)
        .status()
        .map_err(|e| format!("cp: {e}"))?;
    if !status.success() {
        return Err(format!("cp {} -> {} failed", src.display(), dest.display()));
    }
    Ok(())
}

/// The uuid and MAC of a domain that already exists, if one does.
///
/// Read out of the inactive definition rather than tracked on our side: libvirt
/// is the authority on what it allocated, and a file of ours could go stale
/// against a domain edited with `virsh edit`.
fn existing_identity(name: &str) -> Option<Identity> {
    let out = Command::new("virsh")
        .args(["--connect", CONNECT, "dumpxml", "--inactive", name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let xml = String::from_utf8_lossy(&out.stdout);
    Some(Identity {
        uuid: between(&xml, "<uuid>", "</uuid>")?.to_string(),
        mac: between(&xml, "<mac address='", "'").map(str::to_string),
    })
}

fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let rest = &text[text.find(open)? + open.len()..];
    Some(&rest[..rest.find(close)?])
}

/// Where the guest can reach this host's repository server.
///
/// Asked of libvirt rather than hardcoded: the guest sees the host as its
/// network's gateway, and which address that is belongs to the network's
/// definition. `default` is 192.168.122.1 out of the box and something else the
/// moment anyone edits it, so guessing would produce a seed that configures
/// repositories the instance cannot reach -- and `pkg` reports that as a fetch
/// failure, several steps from the cause.
fn repo_base_url(network: &str) -> Result<String, String> {
    let out = Command::new("virsh")
        .args(["--connect", CONNECT, "net-dumpxml", network])
        .output()
        .map_err(|e| format!("virsh net-dumpxml {network}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "virsh net-dumpxml {network}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let xml = String::from_utf8_lossy(&out.stdout);
    let gateway = between(&xml, "<ip address='", "'")
        .ok_or_else(|| format!("libvirt network {network} declares no ip address"))?;
    Ok(format!("http://{gateway}:{REPO_PORT}"))
}

fn define(name: &str, xml: &str, dir: &Path) -> Result<(), String> {
    // Written beside the disk rather than into a temp dir: when a domain
    // misbehaves, the document it was defined from is the first thing anyone
    // wants, and it should still be there.
    let path = dir.join("domain.xml");
    std::fs::write(&path, xml).map_err(|e| format!("{}: {e}", path.display()))?;
    let out = Command::new("virsh")
        .args(["--connect", CONNECT, "define"])
        .arg(&path)
        .output()
        .map_err(|e| format!("virsh: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "virsh define {name} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn parse_args() -> Result<Args, String> {
    let mut composition = None;
    let mut image = None;
    let mut name = None;
    let mut ssh_key = None;
    let mut repo_base_url = None;
    let mut layout = Layout::NoCloud;
    let mut memory_mib = 2048;
    let mut vcpus = 2;
    let mut replace_disk = false;
    let mut dry_run = false;

    let mut argv = std::env::args().skip(1);
    while let Some(arg) = argv.next() {
        let mut value = |flag: &str| -> Result<String, String> {
            argv.next().ok_or_else(|| format!("{flag} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--composition" => composition = Some(PathBuf::from(value("--composition")?)),
            "--image" => image = Some(PathBuf::from(value("--image")?)),
            "--name" => name = Some(value("--name")?),
            "--ssh-key" => ssh_key = Some(PathBuf::from(value("--ssh-key")?)),
            "--repo-base-url" => repo_base_url = Some(value("--repo-base-url")?),
            "--layout" => {
                let v = value("--layout")?;
                layout = match v.as_str() {
                    "nocloud" | "cidata" => Layout::NoCloud,
                    "openstack" | "config-2" => Layout::OpenStack,
                    other => return Err(format!("--layout {other}: want nocloud or openstack")),
                }
            }
            "--memory-mib" => {
                memory_mib = value("--memory-mib")?.parse().map_err(|e| format!("--memory-mib: {e}"))?
            }
            "--vcpus" => vcpus = value("--vcpus")?.parse().map_err(|e| format!("--vcpus: {e}"))?,
            "--replace-disk" => replace_disk = true,
            "--dry-run" => dry_run = true,
            other => return Err(format!("unknown argument {other}\n\n{USAGE}")),
        }
    }

    let ssh_key = ssh_key.unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join(".ssh")
            .join("id_ed25519.pub")
    });
    Ok(Args {
        composition: composition.ok_or_else(|| format!("--composition is required\n\n{USAGE}"))?,
        image: image.ok_or_else(|| format!("--image is required\n\n{USAGE}"))?,
        name,
        ssh_key,
        repo_base_url,
        layout,
        memory_mib,
        vcpus,
        replace_disk,
        dry_run,
    })
}
