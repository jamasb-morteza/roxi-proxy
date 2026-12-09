#[cfg(target_os = "linux")]
fn main() {
    use roxiproxy_network_helper::adapters::IsolatedBoundary;
    use std::io::{self, BufRead, Write};
    let pid = std::env::args()
        .nth(1)
        .expect("relay pid")
        .parse()
        .expect("numeric relay pid");
    let mut boundary = IsolatedBoundary::capture(pid).expect("isolated topology required");
    println!("READY");
    for line in io::stdin().lock().lines() {
        match line.unwrap().as_str() {
            "verify" => println!("{:?}", boundary.verify()),
            "revoke" => println!("{:?}", boundary.revoke()),
            "quit" => break,
            _ => panic!("unknown fixture request"),
        }
        io::stdout().flush().unwrap();
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
