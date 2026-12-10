//! Offline release and resource operator surface. No build, network, service,
//! credential, or deployment action is performed here.

use std::path::PathBuf;
use watchdog_native::host::{NativeTarget, ReleasePin};
use watchdog_native::platform::release::{
    build_manifest, inspect_binary_abi, policy_hash, rollback_release, select_release,
    verify_release, write_manifest, BuildProvenance,
};
use watchdog_native::platform::resource::{format_report, read_self_scope};

fn main() {
    match run() {
        Ok(()) => {}
        Err(detail) => {
            eprintln!("{detail}");
            std::process::exit(64);
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("manifest") => {
            let root = path_arg(args.next(), "root")?;
            let source_sha = value(args.next(), "source-sha")?;
            let tree_sha = value(args.next(), "tree-sha")?;
            let rustc = value(args.next(), "rustc")?;
            let compiler = value(args.next(), "compiler")?;
            let linker = value(args.next(), "linker")?;
            let cargo_lock_sha256 = value(args.next(), "cargo-lock-sha256")?;
            let target = target(args.next())?;
            let policy_sha256 = policy_hash(&root).map_err(|error| error.to_string())?;
            let pin = ReleasePin::new(source_sha, policy_sha256, target)
                .map_err(|error| error.to_string())?;
            let manifest = build_manifest(
                &root,
                &pin,
                &pin.git_sha,
                &tree_sha,
                &BuildProvenance::new(rustc, compiler, linker),
                &cargo_lock_sha256,
            )
            .map_err(|error| error.to_string())?;
            write_manifest(&root, &manifest).map_err(|error| error.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&manifest).map_err(|error| error.to_string())?
            );
            Ok(())
        }
        Some("verify") => {
            let home = path_arg(args.next(), "home")?;
            let pin = pin_args(&mut args)?;
            let verified = verify_release(&home, &pin).map_err(|error| error.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&verified.manifest).map_err(|error| error.to_string())?
            );
            Ok(())
        }
        Some("select") => {
            let home = path_arg(args.next(), "home")?;
            let pin = pin_args(&mut args)?;
            let expected = optional_path(args.next())?;
            let policy = value(args.next(), "policy-sha256")?;
            let selected = select_release(&home, &pin, expected.as_deref(), &policy)
                .map_err(|error| error.to_string())?;
            println!("{}", selected.display());
            Ok(())
        }
        Some("rollback") => {
            let home = path_arg(args.next(), "home")?;
            let expected = optional_path(args.next())?;
            let policy = args.next();
            let restored = rollback_release(&home, expected.as_deref(), policy.as_deref())
                .map_err(|error| error.to_string())?;
            println!("{}", restored.display());
            Ok(())
        }
        Some("abi") => {
            let path = path_arg(args.next(), "path")?;
            let target = target(args.next())?;
            let evidence = inspect_binary_abi(&path, target).map_err(|error| error.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&evidence).map_err(|error| error.to_string())?
            );
            Ok(())
        }
        Some("resource") => {
            print!("{}", format_report(&read_self_scope()));
            Ok(())
        }
        _ => Err("usage: manifest|verify|select|rollback|abi|resource".to_owned()),
    }
}

fn pin_args(args: &mut impl Iterator<Item = String>) -> Result<ReleasePin, String> {
    let sha = value(args.next(), "sha")?;
    let policy = value(args.next(), "policy-sha256")?;
    let target = target(args.next())?;
    ReleasePin::new(sha, policy, target).map_err(|error| error.to_string())
}

fn target(value: Option<String>) -> Result<NativeTarget, String> {
    match value.as_deref() {
        Some("linux-arm64") => Ok(NativeTarget::LinuxArm64),
        Some("macos-arm64") => Ok(NativeTarget::MacosArm64),
        _ => Err("invalid target".to_owned()),
    }
}

fn value(value: Option<String>, name: &str) -> Result<String, String> {
    value.ok_or_else(|| format!("missing {name}"))
}

fn path_arg(value: Option<String>, name: &str) -> Result<PathBuf, String> {
    value
        .map(PathBuf::from)
        .ok_or_else(|| format!("missing {name}"))
}

fn optional_path(value: Option<String>) -> Result<Option<PathBuf>, String> {
    match value.as_deref() {
        None | Some("-") | Some("none") => Ok(None),
        Some(_) => Ok(value.map(PathBuf::from)),
    }
}
