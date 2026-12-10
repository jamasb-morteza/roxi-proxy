#[cfg(target_os = "linux")]
fn main() {
    use roxiproxy_network_helper::{
        actions::OwnedNamespace, adapters::ProvisionedNamespace, models::RouteKey,
    };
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
    if args
        .first()
        .is_some_and(|a| a == "--provisioned-bridge-launch")
    {
        assert_eq!(args.len(), 3);
        roxiproxy_network_helper::actions::provisioned_bridge_entry(
            args[1].parse().unwrap(),
            std::path::Path::new(&args[2]),
        )
        .expect("provisioned entry");
        return;
    }
    if args
        .first()
        .is_some_and(|a| a == "--recover-provisioned-bridge")
    {
        assert_eq!(args.len(), 3);
        ProvisionedNamespace::recover_bridge_fixture(
            std::path::Path::new(&args[1]),
            RouteKey {
                slot: args[2].parse().unwrap(),
                generation: 1,
            },
        )
        .expect("recover abandoned fixture");
        return;
    }
    let mut provision = if args.first().is_some_and(|a| a == "--provisioned-bridge") {
        assert_eq!(args.len(), 2);
        Some(
            ProvisionedNamespace::provision_bridge_fixture(
                std::path::Path::new(&args[1]),
                RouteKey {
                    slot: u64::from(std::process::id()),
                    generation: 1,
                },
            )
            .expect("provisioned boundary"),
        )
    } else {
        assert!(args.is_empty());
        None
    };
    let mut owned = match provision.as_mut() {
        Some(provision) => OwnedNamespace::launch_provisioned_bridge_fixture(provision),
        None => OwnedNamespace::launch_bridge_fixture(),
    }
    .expect("owned bridge fixture");
    println!("READY {}", owned.init_pid());
    io::stdout().flush().unwrap();
    let mut lines = io::stdin().lock().lines();
    let path = lines.next().expect("transport path").expect("control pipe");
    let secret = zeroize::Zeroizing::new(lines.next().expect("secret").expect("control pipe"));
    owned
        .connect_bridge_fixture(std::path::Path::new(&path), &secret)
        .expect("one-shot bridge");
    let _ = lines.next();
    if let Some(provision) = provision.as_mut() {
        provision
            .begin_fixture_revocation()
            .expect("durable bridge revocation");
    }
    owned.stop().expect("owned teardown");
    drop(owned);
    if let Some(provision) = provision {
        provision.release().expect("provision release");
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
