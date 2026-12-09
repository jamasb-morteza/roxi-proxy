#[cfg(target_os = "linux")]
fn main() {
    use roxiproxy_network_helper::actions::OwnedNamespace;
    use std::io::{self, Write};
    let mut owned = OwnedNamespace::launch().expect("owned fixture namespace");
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
