//! Shares this computer on the LAN, without the kessl program around it (no server, no
//! service): a test of the host alone. It accepts its share link (printed at start): anyone on
//! the network holding it can control this computer while it runs.
//!
//! cargo run -p kessl-host --example host -- [--test-pattern] [--view-only] [port]

use std::net::SocketAddr;

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let port = args.iter().find_map(|a| a.parse::<u16>().ok()).unwrap_or(kessl_proto::DEFAULT_PORT);
    let config_dir = std::env::temp_dir().join("kessl-host-example");
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build()?;
    runtime.block_on(kessl_host::run(
        kessl_host::HostConfig {
            bind: SocketAddr::from(([0, 0, 0, 0], port)),
            config_dir,
            rotate_token: false,
            allow_link: true,
            public_addr: std::env::var("KESSL_PUBLIC_ADDR").ok(),
            host_name: "kessl-host-example".into(),
            test_pattern: args.iter().any(|a| a == "--test-pattern"),
            allow_input: !args.iter().any(|a| a == "--view-only"),
            files: kessl_host::FileAccess::Here,
            server: None,
            codes: Default::default(),
            confirm: None,
        },
        args.iter().any(|a| a == "--code"),
    ))
}
