use roxiproxy_network_helper::{
    actions::{LifecycleError, RouteLifecycle},
    adapters::LinuxFixtureBackend,
    models::{RevisionFence, RouteKey, RouteSpec},
};
use std::{
    io::{self, BufRead, Write},
    time::Instant,
};
fn main() {
    let backend = LinuxFixtureBackend::new().expect("isolated fixture required");
    let owner = backend.owner();
    let mut lifecycle = RouteLifecycle::new(backend);
    let mut spec = RouteSpec {
        owner,
        key: RouteKey {
            slot: 1,
            generation: 1,
        },
        revisions: RevisionFence {
            application: 1,
            group: None,
            profile: 1,
        },
    };
    println!("READY");
    for line in io::stdin().lock().lines() {
        match line.unwrap().as_str() {
            "apply" => {
                let now = Instant::now();
                let result = lifecycle
                    .admit(spec, owner, spec.revisions, true, now)
                    .and_then(|r| lifecycle.apply(r, owner, spec.revisions, now));
                println!("{result:?}");
            }
            "revoke" => println!("{:?}", lifecycle.revoke(spec, owner)),
            "release" => {
                let result = lifecycle.release(spec, owner);
                println!("{result:?}");
                if result.is_ok() {
                    spec.key.generation += 1;
                }
            }
            "collision" => {
                let now = Instant::now();
                let r = lifecycle
                    .admit(spec, owner, spec.revisions, true, now)
                    .unwrap();
                assert_eq!(
                    lifecycle.apply(r, owner, spec.revisions, now),
                    Err(LifecycleError::RecoveryRequired)
                );
                println!("COLLISION");
                break;
            }
            "quit" => break,
            _ => panic!("invalid fixture command"),
        }
        io::stdout().flush().unwrap();
    }
}
