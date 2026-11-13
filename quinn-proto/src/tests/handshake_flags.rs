//! Adversarial tests for the resumption and 0-RTT flags
//!
//! The flags must tell what the handshake did on both endpoints alike, and admit that they don't
//! know yet rather than guess: with a HelloRetryRequest, with resumption but no 0-RTT on either
//! endpoint's account, and for connections that never complete.

use super::*;

/// What a connection reports: whether it was resumed, and whether 0-RTT was accepted
fn flags(conn: &Connection) -> (Option<bool>, Option<bool>) {
    (conn.crypto_session().resumed(), conn.zero_rtt_accepted())
}

#[track_caller]
fn assert_flags(
    pair: &Pair,
    client_ch: ConnectionHandle,
    server_ch: ConnectionHandle,
    expected: (bool, bool),
) {
    let expected = (Some(expected.0), Some(expected.1));
    assert_eq!(
        flags(&pair.client.connections[&client_ch]),
        expected,
        "client"
    );
    assert_eq!(
        flags(&pair.server.connections[&server_ch]),
        expected,
        "server"
    );
}

/// Close the connection from the client, and have the client connect from a new port next
fn close(pair: &mut Pair, client_ch: ConnectionHandle) {
    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .close(now, VarInt(0), Bytes::new());
    pair.drive();
    pair.client.addr = SocketAddr::new(
        Ipv6Addr::LOCALHOST.into(),
        CLIENT_PORTS.lock().unwrap().next().unwrap(),
    );
}

/// The TLS configuration of a server which resumes sessions, but doesn't accept 0-RTT
///
/// With `only_group`, the server has no other key exchange group. Unless that is the group a
/// client sends a key share for first, the server asks for a new ClientHello.
fn server_crypto(only_group: Option<rustls::NamedGroup>) -> rustls::ServerConfig {
    let mut provider = default_provider();
    if let Some(only_group) = only_group {
        provider
            .kx_groups
            .retain(|group| group.name() == only_group);
        assert_eq!(provider.kx_groups.len(), 1);
    }
    let key = PrivatePkcs8KeyDer::from(CERTIFIED_KEY.signing_key.serialize_der());
    let cert = CERTIFIED_KEY.cert.der().clone();
    let crypto = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], PrivateKeyDer::from(key))
        .unwrap();
    assert_eq!(crypto.max_early_data_size, 0);
    crypto
}

fn server_config(crypto: rustls::ServerConfig) -> ServerConfig {
    ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto).unwrap()))
}

/// A server which resumes sessions, but doesn't accept 0-RTT
///
/// With `retry`, it lacks the key exchange group that clients send a key share for first, and so
/// asks for a new ClientHello.
fn server_config_without_0rtt(retry: bool) -> ServerConfig {
    server_config(server_crypto(
        retry.then_some(rustls::NamedGroup::secp256r1),
    ))
}

#[test]
fn hello_retry_request() {
    let _guard = subscribe();
    let mut pair = Pair::new(Default::default(), server_config_without_0rtt(true));
    let config = client_config();

    let client_ch = pair.begin_connect(config.clone());
    pair.drive_client();
    pair.drive_server();
    // The server asked for a new ClientHello. Until it has seen that one, nothing is settled:
    // the handshake it starts may still resume a session.
    let server_ch = pair.server.assert_accept();
    assert_eq!(flags(pair.server_conn_mut(server_ch)), (None, None));
    assert_eq!(flags(pair.client_conn_mut(client_ch)), (None, None));
    // The same goes for the client, once it has seen the request
    pair.drive_client();
    assert_eq!(flags(pair.client_conn_mut(client_ch)), (None, None));

    pair.drive();
    assert_flags(&pair, client_ch, server_ch, (false, false));

    // The session can be resumed all the same
    close(&mut pair, client_ch);
    let client_ch = pair.begin_connect(config);
    assert!(!pair.client_conn_mut(client_ch).has_0rtt());
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_flags(&pair, client_ch, server_ch, (true, false));
}

/// The ClientHello that answers a HelloRetryRequest can resume a session
///
/// Between the request and that ClientHello, a full handshake is no more than a guess, which the
/// flags must not report: an answer, once given, doesn't change. 0-RTT is ruled out either way.
#[test]
fn resumption_after_hello_retry_request() {
    let _guard = subscribe();
    // Both servers accept 0-RTT and keep their sessions in one place, but each has a single key
    // exchange group, and not the same one
    let mut first = server_crypto(Some(rustls::NamedGroup::secp256r1));
    first.max_early_data_size = u32::MAX;
    let mut second = server_crypto(Some(rustls::NamedGroup::secp384r1));
    second.max_early_data_size = u32::MAX;
    second.session_storage = first.session_storage.clone();

    let mut pair = Pair::new(Default::default(), server_config(first));
    let config = client_config();
    let client_ch = pair.begin_connect(config.clone());
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_flags(&pair, client_ch, server_ch, (false, false));
    close(&mut pair, client_ch);

    // The client offers to resume the session, with 0-RTT, and sends a key share for the group
    // that the first server chose. The second server has to ask for another one.
    pair.server
        .set_server_config(Some(Arc::new(server_config(second))));
    let client_ch = pair.begin_connect(config);
    assert!(pair.client_conn_mut(client_ch).has_0rtt());
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s).write(b"0-RTT").unwrap();
    pair.drive_client();
    pair.drive_server();
    let server_ch = pair.server.assert_accept();
    assert_eq!(flags(pair.server_conn_mut(server_ch)), (None, None));
    pair.drive_client();
    assert_eq!(flags(pair.client_conn_mut(client_ch)), (None, None));

    // The second ClientHello resumes the session, without 0-RTT
    pair.drive();
    assert_flags(&pair, client_ch, server_ch, (true, false));
    assert!(!pair.client_conn_mut(client_ch).accepted_0rtt());
}

/// A server knows both flags when it announces the handshake data, also if it had to ask for a
/// new ClientHello first
#[test]
fn flags_with_handshake_data_after_hello_retry_request() {
    let _guard = subscribe();
    const ALPN: &[u8] = b"foo";
    let mut crypto = server_crypto(Some(rustls::NamedGroup::secp256r1));
    crypto.alpn_protocols = vec![ALPN.into()];
    let mut pair = Pair::new(Default::default(), server_config(crypto));
    pair.begin_connect(ClientConfig::new(Arc::new(client_crypto_with_alpn(vec![
        ALPN.into(),
    ]))));

    let mut ready = false;
    while pair.step() {
        for conn in pair.server.connections.values_mut() {
            while let Some(event) = conn.poll() {
                if let Event::HandshakeDataReady = event {
                    assert!(conn.is_handshaking());
                    assert_eq!(flags(conn), (Some(false), Some(false)));
                    ready = true;
                }
            }
        }
    }
    assert!(ready);
}

#[test]
fn server_without_0rtt() {
    let _guard = subscribe();
    let mut pair = Pair::new(Default::default(), server_config_without_0rtt(false));
    let config = client_config();

    let mut client_ch = pair.begin_connect(config.clone());
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_flags(&pair, client_ch, server_ch, (false, false));

    for _ in 0..2 {
        close(&mut pair, client_ch);
        client_ch = pair.begin_connect(config.clone());
        // The server's tickets don't allow for 0-RTT
        assert!(!pair.client_conn_mut(client_ch).has_0rtt());
        pair.drive_client();
        pair.drive_server();
        // The server knows where it stands after the first flight
        let server_ch = pair.server.assert_accept();
        assert_eq!(
            flags(pair.server_conn_mut(server_ch)),
            (Some(true), Some(false))
        );
        pair.drive();
        assert_flags(&pair, client_ch, server_ch, (true, false));
    }
}

#[test]
fn client_without_0rtt() {
    let _guard = subscribe();
    // The server accepts 0-RTT
    let mut pair = Pair::default();
    let mut client_crypto = Arc::new(client_crypto());
    let client_ch = pair.begin_connect(ClientConfig::new(client_crypto.clone()));
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_flags(&pair, client_ch, server_ch, (false, false));
    close(&mut pair, client_ch);
    pair.client.connections.clear();
    pair.server.connections.clear();

    // The client resumes the session, but doesn't offer 0-RTT
    let this = Arc::get_mut(&mut client_crypto).expect("QuicClientConfig is shared");
    let inner = Arc::get_mut(&mut this.inner).expect("QuicClientConfig.inner is shared");
    inner.enable_early_data = false;
    let client_ch = pair.begin_connect(ClientConfig::new(client_crypto));
    assert!(!pair.client_conn_mut(client_ch).has_0rtt());
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_flags(&pair, client_ch, server_ch, (true, false));
}

#[test]
fn refused_connection() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.server.handle_incoming = Box::new(|_| IncomingConnectionBehavior::Reject);
    let client_ch = pair.begin_connect(client_config());
    assert_eq!(flags(pair.client_conn_mut(client_ch)), (None, None));
    pair.drive();
    let lost = iter::from_fn(|| pair.client_conn_mut(client_ch).poll())
        .any(|event| matches!(event, Event::ConnectionLost { .. }));
    assert!(lost);
    // There was no handshake to resume anything in, and no 0-RTT data that could have been
    // accepted
    assert_eq!(flags(pair.client_conn_mut(client_ch)), (None, Some(false)));
}

#[test]
fn flags_outlive_the_connection() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.server.handle_incoming = Box::new(validate_incoming);
    let config = client_config();
    let client_ch = pair.begin_connect(config.clone());
    pair.drive();
    pair.server.assert_accept();
    close(&mut pair, client_ch);

    let client_ch = pair.begin_connect(config);
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s).write(b"0-RTT").unwrap();
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_flags(&pair, client_ch, server_ch, (true, true));

    // What the handshake did stays on record after the connection is closed
    close(&mut pair, client_ch);
    assert!(pair.client_conn_mut(client_ch).is_drained());
    assert!(pair.server_conn_mut(server_ch).is_drained());
    assert_flags(&pair, client_ch, server_ch, (true, true));
}
