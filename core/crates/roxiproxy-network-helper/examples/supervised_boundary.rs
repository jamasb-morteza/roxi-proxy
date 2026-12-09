#[cfg(target_os = "linux")]
fn main() {
    use roxiproxy_network_helper::actions::FixtureSupervisor;
    use std::{
        io::{self, Write},
        sync::mpsc,
        thread,
        time::Duration,
    };
    let relay = std::env::args()
        .nth(1)
        .expect("relay pid")
        .parse()
        .expect("numeric pid");
    let mut supervisor = FixtureSupervisor::launch(relay).expect("confined launch");
    println!("READY {}", supervisor.child_pid());
    io::stdout().flush().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        use std::io::BufRead;
        for line in io::stdin().lock().lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(line) if line == "quit" => {
                supervisor.stop().expect("safe stop");
                break;
            }
            Ok(_) => panic!("unknown request"),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                supervisor.stop().expect("safe stop");
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if !supervisor.tick().expect("recovery required") {
            println!("REVOKED");
            io::stdout().flush().unwrap();
            break;
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
