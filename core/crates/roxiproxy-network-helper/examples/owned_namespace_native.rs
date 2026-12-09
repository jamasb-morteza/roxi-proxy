#[cfg(target_os = "linux")]
fn main() {
    use roxiproxy_network_helper::actions::{OwnedNamespace, native_fixture_entry};
    use std::io::{self, Write};
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "--native-fixture-launch") {
        assert_eq!(args.len(), 2);
        native_fixture_entry(args[1].parse().expect("parent pid"))
            .expect("native fixture trampoline");
        return;
    }
    assert!(args.is_empty());
    let mut owned = OwnedNamespace::launch_native_fixture().expect("native owned fixture");
    println!("READY {} {}", owned.wrapper_pid(), owned.init_pid());
    io::stdout().flush().unwrap();
    let mut line = String::new();
    io::stdin().read_line(&mut line).unwrap();
    owned.stop().expect("namespace teardown");
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
