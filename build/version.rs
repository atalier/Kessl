// Build information of `kessl` and `kessl-server` (their build.rs include this file and
// call `build_version`), for the binaries to show:
//   KESSL_BUILD_COMMIT    the commit they are built from, short ("a1b2c3d"); empty when unknown
//   KESSL_BUILD_VERSION   the version and the commit: "0.4.2 (a1b2c3d)", or "0.4.2" when unknown
//
// The commit is KESSL_COMMIT if set (a build without the repository, such as the server
// image built from the sources), else git's HEAD.

use std::path::Path;
use std::process::Command;

const SHORT: usize = 7;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !text.is_empty()).then_some(text)
}

/// Runs this script again when HEAD moves: a checkout, or a commit on a branch.
fn watch_git() {
    let (Some(dir), Some(common)) = (
        git(&["rev-parse", "--path-format=absolute", "--git-dir"]),
        git(&["rev-parse", "--path-format=absolute", "--git-common-dir"]),
    ) else {
        return;
    };
    let (dir, common) = (Path::new(&dir), Path::new(&common));
    // a path that does not exist would run the script at every build
    for path in [dir.join("HEAD"), common.join("refs").join("heads"), common.join("packed-refs")] {
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

/// Emits KESSL_BUILD_COMMIT and KESSL_BUILD_VERSION, and returns KESSL_BUILD_VERSION.
fn build_version() -> String {
    println!("cargo:rerun-if-env-changed=KESSL_COMMIT");
    let given = std::env::var("KESSL_COMMIT").ok().map(|c| c.trim().to_string()).filter(|c| !c.is_empty());
    let commit = match given {
        Some(c) => Some(c),
        None => {
            watch_git();
            git(&["rev-parse", "HEAD"])
        }
    };
    let commit = match commit {
        Some(c) if c.chars().all(|c| c.is_ascii_hexdigit()) => c[..c.len().min(SHORT)].to_ascii_lowercase(),
        Some(c) => {
            println!("cargo:warning=KESSL_COMMIT is not a commit hash ({c}): the build shows no commit");
            String::new()
        }
        None => String::new(),
    };
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let label = if commit.is_empty() { version } else { format!("{version} ({commit})") };
    println!("cargo:rustc-env=KESSL_BUILD_COMMIT={commit}");
    println!("cargo:rustc-env=KESSL_BUILD_VERSION={label}");
    label
}
