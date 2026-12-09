#[cfg(target_os = "linux")]
fn main() {
    use roxiproxy_network_helper::actions::AuthenticatedRelay;
    use std::{
        io::{self, BufRead, Write},
        sync::mpsc,
        thread,
        time::Duration,
    };
    let reject = std::env::args().nth(1).as_deref() == Some("reject");
    let mut relay = AuthenticatedRelay::launch(reject).expect("authenticated fixture");
    let (a, r, e) = relay.pids();
    println!("READY {a} {r} {e}");
    io::stdout().flush().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in io::stdin().lock().lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(line) if line == "quit" => {
                relay.stop().expect("safe stop");
                break;
            }
            Ok(_) => panic!("unknown request"),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                relay.stop().expect("safe stop");
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if !relay.tick().expect("recovery required") {
            println!("REVOKED");
            io::stdout().flush().unwrap();
            break;
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1)
}
