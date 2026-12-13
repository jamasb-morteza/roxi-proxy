#![cfg(target_os = "linux")]
use roxiproxy_core::providers::{
    actions::{observe_application_traffic, probe_telegram_transport},
    adapters::applications::process_start_time,
    dto::SocketPath,
    errors::ProviderError,
};
use std::net::Ipv4Addr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};

#[tokio::test]
async fn actual_kernel_tcp_and_udp_observation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    client.write_all(b"first").await.unwrap();
    let mut data = [0; 5];
    server.read_exact(&mut data).await.unwrap();
    server.write_all(b"reply").await.unwrap();
    client.read_exact(&mut data).await.unwrap();
    let udp1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp1.connect(udp2.local_addr().unwrap()).await.unwrap();
    udp1.send(b"udp").await.unwrap();
    let pid = std::process::id();
    let start = process_start_time(pid).unwrap();
    let report = observe_application_traffic(pid, start, Some(port), 150)
        .await
        .unwrap();
    assert!(!report.route_verified);
    assert!(
        report
            .processes
            .iter()
            .any(|p| p.pid == pid && p.start_ticks == start)
    );
    let tcp = report
        .sockets
        .iter()
        .find(|s| s.protocol == "tcp" && s.peer == listener.local_addr().unwrap().to_string())
        .unwrap();
    assert_eq!(tcp.path, SocketPath::SelectedLocalEndpoint);
    assert_eq!(tcp.owners, vec![pid]);
    assert!(tcp.tcp_bytes_sent.unwrap() >= 5 && tcp.tcp_bytes_received.unwrap() >= 5);
    assert_eq!(tcp.interval_tx_bytes, Some(0));
    assert_eq!(tcp.interval_rx_bytes, Some(0));
    let udp = report
        .sockets
        .iter()
        .find(|s| s.protocol == "udp" && s.peer == udp2.local_addr().unwrap().to_string())
        .unwrap();
    assert_eq!(udp.owners, vec![pid]);
    assert!(udp.interval_rx_bytes.is_none() && udp.interval_tx_bytes.is_none());
    assert!(matches!(
        observe_application_traffic(pid, start + 1, None, 150).await,
        Err(ProviderError::Conflict)
    ));
}

#[tokio::test]
async fn real_socks_wire_exchange_and_rejection_no_direct_fallback() {
    let dc = Ipv4Addr::new(149, 154, 167, 91);
    assert!(matches!(
        probe_telegram_transport(1, dc, 1000, false).await,
        Err(ProviderError::ConsentRequired)
    ));
    assert!(matches!(
        probe_telegram_transport(1, Ipv4Addr::LOCALHOST, 1000, true).await,
        Err(ProviderError::InvalidField(_))
    ));
    for reject in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut hello = [0; 3];
            s.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();
            let mut connect = [0; 10];
            s.read_exact(&mut connect).await.unwrap();
            assert_eq!(connect, [5, 1, 0, 1, 149, 154, 167, 91, 1, 187]);
            if reject {
                s.write_all(&[5, 5, 0, 1]).await.unwrap();
                return;
            }
            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut req = [0; 42];
            s.read_exact(&mut req).await.unwrap();
            let mut body = 0x05162463u32.to_le_bytes().to_vec();
            body.extend(&req[26..42]);
            body.extend([7; 16]);
            body.extend([1, 15, 0, 0]);
            body.extend(0x1cb5c415u32.to_le_bytes());
            body.extend(1u32.to_le_bytes());
            body.extend(42u64.to_le_bytes());
            let mut packet = vec![0; 8];
            packet.extend(1u64.to_le_bytes());
            packet.extend((body.len() as u32).to_le_bytes());
            packet.extend(body);
            s.write_u8((packet.len() / 4) as u8).await.unwrap();
            s.write_all(&packet).await.unwrap();
        });
        let result = probe_telegram_transport(port, dc, 2000, true).await;
        if reject {
            assert!(matches!(result, Err(ProviderError::ProxyRejected)));
        } else {
            let r = result.unwrap();
            assert!(r.nonce_matched && !r.authenticated);
        }
        server.await.unwrap();
    }
}
