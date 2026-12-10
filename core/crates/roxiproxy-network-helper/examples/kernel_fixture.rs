use roxiproxy_network_helper::{
    actions::{LifecycleError, OwnershipJournal, RouteLifecycle},
    adapters::LinuxFixtureBackend,
    models::{RevisionFence, RouteKey, RouteSpec},
};
use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
    time::Instant,
};

fn build_spec(owner: roxiproxy_network_helper::models::RouteOwner, generation: u64) -> RouteSpec {
    RouteSpec {
        owner,
        key: RouteKey {
            slot: 1,
            generation,
        },
        revisions: RevisionFence {
            application: 1,
            group: None,
            profile: 1,
        },
    }
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    assert_eq!(args.len(), 2);
    assert_eq!(args[0], "--journal-dir");
    let journal_dir = PathBuf::from(&args[1]);
    let backend = LinuxFixtureBackend::new().expect("isolated fixture required");
    let owner = backend.owner();
    let journal = OwnershipJournal::open(&journal_dir).expect("private ownership journal");
    let mut lifecycle = RouteLifecycle::open(backend, journal).expect("restart reconciliation");
    let mut spec = build_spec(
        owner,
        lifecycle.next_generation(1).expect("generation available"),
    );

    println!("READY");
    io::stdout().flush().unwrap();
    for line in io::stdin().lock().lines() {
        match line.unwrap().as_str() {
            "apply" => {
                let now = Instant::now();
                let result = lifecycle
                    .admit(spec, owner, spec.revisions, true, now)
                    .and_then(|receipt| lifecycle.apply(receipt, owner, spec.revisions, now));
                println!("{result:?}");
            }
            "revoke" => println!("{:?}", lifecycle.revoke(spec, owner)),
            "reconcile" => println!("{:?}", lifecycle.reconcile(spec, None)),
            "generation" => println!("{}", spec.key.generation),
            "release" => {
                let result = lifecycle.release(spec, owner);
                println!("{result:?}");
                if result.is_ok() {
                    spec = build_spec(
                        owner,
                        lifecycle.next_generation(1).expect("generation available"),
                    );
                }
            }
            "release-recovered" => {
                let recovered = lifecycle.recovered_entries();
                let result = recovered
                    .first()
                    .copied()
                    .ok_or(LifecycleError::Stale)
                    .and_then(|old| lifecycle.release_recovered(old));
                println!("{result:?}");
                if result.is_ok() {
                    spec = build_spec(
                        owner,
                        lifecycle.next_generation(1).expect("generation available"),
                    );
                }
            }
            "collision" => {
                let now = Instant::now();
                let result = lifecycle
                    .admit(spec, owner, spec.revisions, true, now)
                    .and_then(|receipt| lifecycle.apply(receipt, owner, spec.revisions, now));
                assert_eq!(result, Err(LifecycleError::RecoveryRequired));
                println!("COLLISION");
                break;
            }
            "quit" => break,
            _ => panic!("invalid fixture command"),
        }
        io::stdout().flush().unwrap();
    }
}
