#[cfg(target_os = "linux")]
fn main() {
    use roxiproxy_network_helper::actions::OwnedNamespace;
    use std::io::{self, BufRead, Write};
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--native-bridge-payload"] {
        roxiproxy_network_helper::actions::native_bridge_payload()
            .expect("confined native payload");
        return;
    }
    if args.first().is_some_and(|a| a == "--native-bridge-launch") {
        assert_eq!(args.len(), 3);
        roxiproxy_network_helper::actions::native_bridge_entry(
            args[1].parse().unwrap(),
            std::path::Path::new(&args[2]),
        )
        .expect("native confinement entry");
        return;
    }
    if args == ["--native-bridge-descendant"] {
        roxiproxy_network_helper::actions::native_bridge_descendant().expect("confined descendant");
        return;
    }
    assert!(args.is_empty());
    let mut owned = OwnedNamespace::launch_bridge_fixture().expect("owned bridge fixture");
    println!("READY {}", owned.init_pid());
    io::stdout().flush().unwrap();
    let mut lines = io::stdin().lock().lines();
    let path = lines.next().expect("transport path").expect("control pipe");
    let secret = zeroize::Zeroizing::new(lines.next().expect("secret").expect("control pipe"));
    owned
        .connect_bridge_fixture(std::path::Path::new(&path), &secret)
        .expect("one-shot bridge");
    let _ = lines.next();
    owned.stop().expect("owned teardown");
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
