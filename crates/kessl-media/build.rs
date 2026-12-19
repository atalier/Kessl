fn main() {
    println!("cargo:rerun-if-changed=csrc");
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        // NVENC struct handling in C, against NVIDIA's header (see csrc/kessl_nvenc.c).
        cc::Build::new().file("csrc/kessl_nvenc.c").include("csrc").warnings(true).compile("kessl_nvenc");
    }
}
