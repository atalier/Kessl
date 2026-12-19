// Build script of the app: its build information (build/version.rs, shared with the server)
// and, on Windows, the resources of kessl.exe and kessl-cli.exe: the icon (the windows ask
// for icon 1), the version information shown in their Properties > Details, and the manifest
// (assets/kessl.manifest). Antivirus heuristics distrust a program without them.

include!("build/version.rs");

const ICON: &str = "assets/kessl.ico";
const MANIFEST: &str = "assets/kessl.manifest";

fn main() {
    let version = build_version();
    println!("cargo:rerun-if-changed={ICON}");
    println!("cargo:rerun-if-changed={MANIFEST}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        for (bin, description) in [("kessl", "Kessl"), ("kessl-cli", "Kessl command line")] {
            windows_resources(bin, description, &version);
        }
    }
}

fn windows_resources(bin: &str, description: &str, version: &str) {
    let mut res = winresource::WindowsResource::new();
    res.set_icon(ICON)
        .set_manifest_file(MANIFEST)
        .set("ProductName", "Kessl")
        .set("FileDescription", description)
        .set("ProductVersion", version)
        .set("CompanyName", "Atalier")
        .set("LegalCopyright", "© Atalier and the Kessl contributors, AGPL-3.0-or-later")
        .set("InternalName", bin)
        .set("OriginalFilename", &format!("{bin}.exe"));
    if let Err(e) = res.compile_for(bin) {
        panic!("the resources of {bin}.exe (rc.exe, from the Windows SDK): {e}");
    }
}
