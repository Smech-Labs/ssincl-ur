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

use test_vm::libvirt::{domain_xml, DomainSpec};
use test_vm::{Layout, Seed};

const CONNECT: &str = "qemu:///system";
/// Under /var/tmp because that is where libvirt's qemu can read from without a
/// relabel dance, and it survives a reboot.
const VM_ROOT: &str = "/var/tmp/urlinux-vm";

struct Args {
    composition: PathBuf,
    image: PathBuf,
    name: Option<String>,
    ssh_key: PathBuf,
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

    let dir = PathBuf::from(VM_ROOT).join(&name);
    let disk = dir.join("disk.qcow2");
    let seed_iso = dir.join("seed.iso");

    let mut spec = DomainSpec::new(&name, &disk);
    spec.seed_iso = Some(seed_iso.clone());
    spec.memory_mib = args.memory_mib;
    spec.vcpus = args.vcpus;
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

/// Reflink where the filesystem can, a full copy where it cannot. `cp` rather
/// than `std::fs::copy` for exactly that: a 4 GiB image that shares extents
/// with the artifact costs nothing to make.
fn copy_image(src: &Path, dest: &Path) -> Result<(), String> {
    if !src.exists() {
        return Err(format!("{}: no such image", src.display()));
    }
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
        layout,
        memory_mib,
        vcpus,
        replace_disk,
        dry_run,
    })
}
