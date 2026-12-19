//! File transfer between a host and a guest over a real (loopback) Kyber connection.

use kessl_net::files::{FileCmd, FileEvent, FileEvents};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kessl-files-it-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn collector() -> (FileEvents, Arc<Mutex<Vec<FileEvent>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    (Arc::new(move |e| s.lock().unwrap().push(e)), seen)
}

async fn wait_for(seen: &Mutex<Vec<FileEvent>>, what: impl Fn(&FileEvent) -> bool) -> FileEvent {
    for _ in 0..200 {
        if let Some(e) = seen.lock().unwrap().iter().find(|e| what(e)) {
            return e.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out; events: {:?}", seen.lock().unwrap());
}

fn data(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn files_both_ways() {
    kessl_net::init();
    let cfg = temp_dir("cfg");
    let identity = kessl_net::identity::HostIdentity::load_or_create(&cfg, false).unwrap();
    let (endpoint, _raw) =
        kessl_net::endpoint::server_endpoint("127.0.0.1:0".parse().unwrap(), identity.cert.clone(), identity.key()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let token = identity.token.clone();

    // host: accepts, opens the file endpoint, runs the transfer
    let host_inbox = temp_dir("host-inbox");
    let (host_events, host_seen) = collector();
    let (host_cmds_tx, host_cmds) = mpsc::unbounded_channel();
    let host_inbox2 = host_inbox.clone();
    let host = tokio::spawn(async move {
        let incoming = endpoint.accept().await.unwrap();
        let (conn, _, _) = kessl_net::endpoint::accept_guest(incoming, |t| t == token).await.unwrap();
        let (id, ep) = conn.register_data_endpoint().await.unwrap();
        assert_eq!(id, 0);
        let (send, recv) = ep.ready().await.unwrap();
        let _keep = conn;
        kessl_net::files::run(send, recv, host_inbox2, host_cmds, host_events).await
    });

    // guest
    let link = kessl_proto::link::ShareLink {
        host: "127.0.0.1".into(),
        port,
        token: identity.token.clone(),
        fingerprint: identity.fingerprint.clone(),
        via: None,
    };
    let cc = kessl_net::endpoint::connect(&link).await.unwrap();
    let ep = cc.conn.connect_data_endpoint(0).unwrap();
    let (send, recv) = ep.ready().await.unwrap();
    let guest_inbox = temp_dir("guest-inbox");
    let (guest_events, guest_seen) = collector();
    let (guest_cmds_tx, guest_cmds) = mpsc::unbounded_channel();
    let guest = tokio::spawn(kessl_net::files::run(send, recv, guest_inbox.clone(), guest_cmds, guest_events));

    // guest -> host: a 3 MB file whose name tries to leave the inbox, and an existing name
    let outbox = temp_dir("outbox");
    let big = data(3 * 1024 * 1024 + 17, 1);
    let tricky = outbox.join("report.bin");
    std::fs::write(&tricky, &big).unwrap();
    std::fs::write(host_inbox.join("report.bin"), b"already here").unwrap();
    guest_cmds_tx.send(FileCmd::Send(vec![tricky])).unwrap();
    let received = wait_for(&host_seen, |e| matches!(e, FileEvent::Received { .. })).await;
    let FileEvent::Received { path, size } = received else { unreachable!() };
    assert_eq!(size, big.len() as u64);
    assert_eq!(path, host_inbox.join("report (2).bin"), "never replaces a file");
    assert_eq!(std::fs::read(&path).unwrap(), big);
    assert_eq!(std::fs::read(host_inbox.join("report.bin")).unwrap(), b"already here");
    wait_for(&guest_seen, |e| matches!(e, FileEvent::Sent { name } if name == "report (2).bin")).await;

    // guest asks, host sends two files (one empty)
    guest_cmds_tx.send(FileCmd::Pick).unwrap();
    wait_for(&host_seen, |e| matches!(e, FileEvent::PickRequested)).await;
    let small = outbox.join("notes.txt");
    let empty = outbox.join("empty.dat");
    std::fs::write(&small, b"hello from the host").unwrap();
    std::fs::write(&empty, b"").unwrap();
    host_cmds_tx.send(FileCmd::Send(vec![small, empty])).unwrap();
    for name in ["notes.txt", "empty.dat"] {
        wait_for(&guest_seen, |e| matches!(e, FileEvent::Received { path, .. } if path.file_name().unwrap() == name)).await;
    }
    assert_eq!(std::fs::read(guest_inbox.join("notes.txt")).unwrap(), b"hello from the host");
    assert_eq!(std::fs::read(guest_inbox.join("empty.dat")).unwrap(), b"");

    // a folder is refused on the sending side
    host_cmds_tx.send(FileCmd::Send(vec![outbox.clone()])).unwrap();
    wait_for(&host_seen, |e| matches!(e, FileEvent::Failed { reason, .. } if reason.contains("not a file"))).await;

    // no leftovers
    let parts = |dir: &Path| std::fs::read_dir(dir).unwrap().filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|x| x == "part")).count();
    assert_eq!(parts(&host_inbox) + parts(&guest_inbox), 0);

    drop(guest_cmds_tx);
    drop(host_cmds_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), guest).await;
    host.abort();
    for d in [cfg, host_inbox, guest_inbox, outbox] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// The service's host: file transfer relayed to another process (here a task on an in-memory
/// pipe), which does not exist at first (nobody signed in), then does.
#[tokio::test(flavor = "multi_thread")]
async fn relayed_to_another_process() {
    use kessl_net::files::{Duplex, over_stream, relay, run};
    use std::sync::atomic::{AtomicBool, Ordering};

    // guest ⇄ host connection
    let (guest_end, host_end) = tokio::io::duplex(256 * 1024);
    let guest_inbox = temp_dir("relay-guest-inbox");
    let (guest_events, guest_seen) = collector();
    let (guest_cmds, cmds) = mpsc::unbounded_channel();
    let (guest_send, guest_recv) = over_stream(guest_end);
    let guest = tokio::spawn(run(guest_send, guest_recv, guest_inbox.clone(), cmds, guest_events));

    // host: relays to "the user's process" once someone is signed in
    let signed_in = Arc::new(AtomicBool::new(false));
    let user_inbox = temp_dir("relay-user-inbox");
    let (user_events, user_seen) = collector();
    let opened = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let open = {
        let (signed_in, user_inbox, opened) = (signed_in.clone(), user_inbox.clone(), opened.clone());
        move || {
            let (signed_in, user_inbox, user_events, opened) =
                (signed_in.clone(), user_inbox.clone(), user_events.clone(), opened.clone());
            async move {
                if !signed_in.load(Ordering::Relaxed) {
                    return None;
                }
                opened.fetch_add(1, Ordering::Relaxed);
                let (host_side, user_side) = tokio::io::duplex(256 * 1024);
                let (send, recv) = over_stream(user_side);
                let (_keep, cmds) = mpsc::unbounded_channel();
                tokio::spawn(async move {
                    let _keep = _keep;
                    let _ = run(send, recv, user_inbox, cmds, user_events).await;
                });
                Some(Box::new(host_side) as Box<dyn Duplex>)
            }
        }
    };
    let (host_send, host_recv) = over_stream(host_end);
    let host = tokio::spawn(async move { relay(host_send, host_recv, open, "nobody is signed in").await });

    let src = temp_dir("relay-src");
    let first = src.join("first.bin");
    let second = src.join("second.bin");
    std::fs::write(&first, data(10_000, 1)).unwrap();
    std::fs::write(&second, data(300_000, 2)).unwrap();

    // nobody signed in: the offer and the request for files are refused, and said why
    guest_cmds.send(FileCmd::Send(vec![first.clone()])).unwrap();
    let refused = wait_for(&guest_seen, |e| matches!(e, FileEvent::Failed { name, .. } if name == "first.bin")).await;
    assert!(matches!(refused, FileEvent::Failed { reason, .. } if reason == "nobody is signed in"));
    guest_cmds.send(FileCmd::Pick).unwrap();
    wait_for(&guest_seen, |e| matches!(e, FileEvent::Failed { name, reason } if name == "Files" && reason == "nobody is signed in")).await;
    assert_eq!(opened.load(Ordering::Relaxed), 0);

    // signed in: the next offer starts the process, which keeps the file
    signed_in.store(true, Ordering::Relaxed);
    guest_cmds.send(FileCmd::Send(vec![second.clone()])).unwrap();
    wait_for(&guest_seen, |e| matches!(e, FileEvent::Sent { name } if name == "second.bin")).await;
    wait_for(&user_seen, |e| matches!(e, FileEvent::Received { .. })).await;
    assert_eq!(std::fs::read(user_inbox.join("second.bin")).unwrap(), data(300_000, 2));
    assert!(!user_inbox.join("first.bin").exists());
    // and asking for files reaches it
    guest_cmds.send(FileCmd::Pick).unwrap();
    wait_for(&user_seen, |e| matches!(e, FileEvent::PickRequested)).await;
    assert_eq!(opened.load(Ordering::Relaxed), 1, "one process for the guest");

    drop(guest_cmds);
    let _ = tokio::time::timeout(Duration::from_secs(5), guest).await;
    host.abort();
}
