//! Adversarial tests for `Connection::remote_address_validated`
//!
//! The address of a peer is only to be trusted, for example in logs, while this is `true`. The
//! tests move the client around, also to addresses it is not at, and watch what the server
//! reports at every step.

use super::*;

fn next_client_addr(ip: impl Into<std::net::IpAddr>) -> SocketAddr {
    SocketAddr::new(ip.into(), CLIENT_PORTS.lock().unwrap().next().unwrap())
}

/// Drive the pair until idle, checking the server's view of the client's address at every step
///
/// Addresses in `trusted` are those the client really is or was at. Any other address must
/// never be reported as validated.
fn drive_checked(pair: &mut Pair, server_ch: ConnectionHandle, trusted: &[SocketAddr]) {
    loop {
        let conn = pair.server_conn_mut(server_ch);
        let remote = conn.remote_address();
        assert!(
            trusted.contains(&remote) || !conn.remote_address_validated(),
            "{remote} is reported as validated"
        );
        if !pair.step() {
            break;
        }
    }
}

#[test]
fn every_kind_of_migration_starts_unvalidated() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    assert!(pair.server_conn_mut(server_ch).remote_address_validated());

    let mut trusted = vec![pair.client.addr];
    for addr in [
        // Another port on the same IPv6 address
        next_client_addr(Ipv6Addr::LOCALHOST),
        // Another address family
        next_client_addr(Ipv4Addr::LOCALHOST),
        // Another port on the same IPv4 address, which looks like a NAT rebinding and keeps
        // the congestion state of the path
        next_client_addr(Ipv4Addr::LOCALHOST),
    ] {
        pair.client.addr = addr;
        trusted.push(addr);
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
        pair.drive_server();
        let conn = pair.server_conn_mut(server_ch);
        assert_eq!(conn.remote_address(), addr);
        assert!(!conn.remote_address_validated(), "{addr} before validation");

        drive_checked(&mut pair, server_ch, &trusted);
        let conn = pair.server_conn_mut(server_ch);
        assert_eq!(conn.remote_address(), addr);
        assert!(conn.remote_address_validated(), "{addr} after validation");
        // The client never doubts the address it connected to
        assert!(pair.client_conn_mut(client_ch).remote_address_validated());
    }
}

#[test]
fn spoofed_address_is_never_validated() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let client_addr = pair.client.addr;

    for round in 0..3 {
        // Somebody forwards a packet of the client from an address of their choosing
        let spoofed_addr = next_client_addr(Ipv4Addr::LOCALHOST);
        pair.client_conn_mut(client_ch).ping();
        pair.client.addr = spoofed_addr;
        pair.drive_client();
        pair.drive_server();
        pair.client.addr = client_addr;
        // The client receives nothing that is sent there
        pair.client.inbound.clear();
        let conn = pair.server_conn_mut(server_ch);
        assert_eq!(conn.remote_address(), spoofed_addr, "round {round}");
        assert!(!conn.remote_address_validated(), "round {round}");

        // The client carries on from its own address
        drive_checked(&mut pair, server_ch, &[client_addr]);
        let conn = pair.server_conn_mut(server_ch);
        assert_eq!(conn.remote_address(), client_addr, "round {round}");
        assert!(conn.remote_address_validated(), "round {round}");
    }
}

#[test]
fn spoofed_address_during_a_real_migration() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let old_addr = pair.client.addr;

    // The client moves, and the server learns of it
    let new_addr = next_client_addr(Ipv4Addr::LOCALHOST);
    pair.client.addr = new_addr;
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();
    pair.drive_server();
    assert_eq!(pair.server_conn_mut(server_ch).remote_address(), new_addr);
    assert!(!pair.server_conn_mut(server_ch).remote_address_validated());

    // Before the new address is validated, a packet arrives from yet another address
    let spoofed_addr = next_client_addr(Ipv4Addr::LOCALHOST);
    pair.client.inbound.clear();
    pair.client_conn_mut(client_ch).ping();
    pair.client.addr = spoofed_addr;
    pair.drive_client();
    pair.drive_server();
    pair.client.addr = new_addr;
    pair.client.inbound.clear();
    let conn = pair.server_conn_mut(server_ch);
    assert_eq!(conn.remote_address(), spoofed_addr);
    assert!(!conn.remote_address_validated());

    // The client only ever answers from where it is
    drive_checked(&mut pair, server_ch, &[old_addr, new_addr]);
    let conn = pair.server_conn_mut(server_ch);
    assert_eq!(conn.remote_address(), new_addr);
    assert!(conn.remote_address_validated());
}

#[test]
fn unvalidated_until_the_client_proves_its_address() {
    let _guard = subscribe();
    // Without a retry, the server takes the client's word for its address at first
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.drive_server();
    let server_ch = pair.server.assert_accept();
    assert!(!pair.server_conn_mut(server_ch).remote_address_validated());
    // The client's answer to the server's handshake packets settles it
    pair.drive_client();
    pair.drive_server();
    assert!(pair.server_conn_mut(server_ch).remote_address_validated());
    pair.drive();
    pair.finish_connect(client_ch, server_ch);

    // A token from an earlier connection proves the address before the handshake does
    let mut pair = Pair::default();
    pair.server.handle_incoming = Box::new(validate_incoming);
    let client_ch = pair.begin_connect(client_config());
    for _ in 0..2 {
        pair.drive_client();
        pair.drive_server();
    }
    let server_ch = pair.server.assert_accept();
    assert!(pair.server_conn_mut(server_ch).is_handshaking());
    assert!(pair.server_conn_mut(server_ch).remote_address_validated());
    pair.drive();
    pair.finish_connect(client_ch, server_ch);
    assert!(pair.server_conn_mut(server_ch).remote_address_validated());
}
