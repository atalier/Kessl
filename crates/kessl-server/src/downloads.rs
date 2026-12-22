//! Where the home page sends people for the app: Kessl's releases on GitHub.

const RELEASES: &str = "https://github.com/atalier/kessl/releases";

/// The version, when the release workflow builds this server (`KESSL_RELEASE`): its release has
/// the app of the same version. A server built from the sources has none.
const RELEASE: Option<&str> = match option_env!("KESSL_RELEASE") {
    Some(_) => Some(env!("CARGO_PKG_VERSION")),
    None => None,
};

/// The Windows installer: the file itself, or the latest release's page.
pub fn windows() -> String {
    windows_of(RELEASE)
}

/// Everything there is to download: the zip, the Android TV app…
pub fn all() -> String {
    all_of(RELEASE)
}

fn windows_of(release: Option<&str>) -> String {
    match release {
        Some(v) => format!("{RELEASES}/download/v{v}/kessl-{v}-windows-x64.msi"),
        None => all_of(None),
    }
}

fn all_of(release: Option<&str>) -> String {
    match release {
        Some(v) => format!("{RELEASES}/tag/v{v}"),
        None => format!("{RELEASES}/latest"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names .github/workflows/release.yml gives.
    #[test]
    fn links() {
        let base = "https://github.com/atalier/kessl/releases";
        let v = Some("0.3.0-canary.2");
        assert_eq!(windows_of(v), format!("{base}/download/v0.3.0-canary.2/kessl-0.3.0-canary.2-windows-x64.msi"));
        assert_eq!(all_of(v), format!("{base}/tag/v0.3.0-canary.2"));
        assert_eq!(windows_of(None), format!("{base}/latest"));
    }
}
