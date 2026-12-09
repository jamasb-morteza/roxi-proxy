#[cfg(target_os = "linux")]
fn main() {
    use roxiproxy_network_helper::actions::OwnedNamespace;
    use std::io::{self, BufRead, Write};
    let mut owned = OwnedNamespace::launch_bridge_fixture().expect("owned bridge fixture");
    println!("READY {}", owned.init_pid());
    io::stdout().flush().unwrap();
    let mut lines = io::stdin().lock().lines();
    let path = lines.next().expect("transport path").expect("control pipe");
    owned
        .connect_bridge_fixture(std::path::Path::new(&path))
        .expect("one-shot bridge");
    let _ = lines.next();
    owned.stop().expect("owned teardown");
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
