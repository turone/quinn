//! Edge cases of reliable stream resets (draft-ietf-quic-reliable-stream-reset-11): reliable sizes
//! beyond the data sent or below the data acknowledged, repeated and mixed resets, loss, 0-RTT and
//! a connection closed in the middle of a reset

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use super::*;

const ERROR: VarInt = VarInt(42);
const MSG: &[u8] = &[0xAB; 100];

/// Open a unidirectional stream from the client and write `MSG` to it
fn client_stream_with_msg(pair: &mut Pair, client_ch: ConnectionHandle) -> StreamId {
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(pair.client_send(client_ch, s).write(MSG), Ok(MSG.len()));
    s
}

/// Accept the client's stream `s` and read it until it ends
///
/// Returns the bytes read, how the stream ended and the final size of a reset.
fn server_read_all(
    pair: &mut Pair,
    server_ch: ConnectionHandle,
    s: StreamId,
) -> (Vec<u8>, Result<Option<Chunk>, ReadError>, Option<u64>) {
    while pair.server_streams(server_ch).accept(Dir::Uni).is_some() {}
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(true).unwrap();
    let mut data = Vec::new();
    let end = loop {
        match chunks.next(usize::MAX) {
            Ok(Some(chunk)) => data.extend_from_slice(&chunk.bytes),
            end => break end,
        }
    };
    let final_size = chunks.reset_final_size();
    let _ = chunks.finalize();
    (data, end, final_size)
}

/// A reliable size past the data sent so far still delivers all of it
#[test]
fn reliable_size_beyond_sent() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = connect_with_reset_stream_at(true, true);

    // Nothing was sent before the reset
    let s = client_stream_with_msg(&mut pair, client_ch);
    pair.client_send(client_ch, s).reset_at(ERROR, 60).unwrap();
    pair.drive();
    let (data, end, final_size) = server_read_all(&mut pair, server_ch, s);
    assert_eq!(data, MSG[..60]);
    assert_eq!(end, Err(ReadError::Reset(ERROR)));
    assert_eq!(final_size, Some(MSG.len() as u64));
    pair.drive();
    assert_eq!(pair.client_streams(client_ch).send_streams(), 0);

    // Only part of the reliable data was sent and acknowledged before the reset
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(pair.client_send(client_ch, s).write(&MSG[..10]), Ok(10));
    pair.drive();
    assert_eq!(pair.client_send(client_ch, s).write(&MSG[10..]), Ok(90));
    pair.client_send(client_ch, s).reset_at(ERROR, 60).unwrap();
    pair.drive();
    let (data, end, _) = server_read_all(&mut pair, server_ch, s);
    assert_eq!(data, MSG[..60]);
    assert_eq!(end, Err(ReadError::Reset(ERROR)));
    pair.drive();
    assert_eq!(pair.client_streams(client_ch).send_streams(), 0);
}

/// A reliable size below the acknowledged data needs no more stream data
#[test]
fn reliable_size_below_acked() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = connect_with_reset_stream_at(true, true);
    let s = client_stream_with_msg(&mut pair, client_ch);
    pair.drive();
    let stream_frames = pair.client_conn_mut(client_ch).stats().frame_tx.stream;

    pair.client_send(client_ch, s).reset_at(ERROR, 30).unwrap();
    pair.drive();
    assert_eq!(
        pair.client_conn_mut(client_ch).stats().frame_tx.stream,
        stream_frames,
        "acknowledged data is not sent again"
    );
    // The receiver had all data, but only the reliable part is delivered
    let (data, end, final_size) = server_read_all(&mut pair, server_ch, s);
    assert_eq!(data, MSG[..30]);
    assert_eq!(end, Err(ReadError::Reset(ERROR)));
    assert_eq!(final_size, Some(MSG.len() as u64));
    pair.drive();
    assert_eq!(pair.client_streams(client_ch).send_streams(), 0);
}

/// The reliable size can only shrink, and a larger one arriving late is ignored
#[test]
fn repeated_reset_at() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = connect_with_reset_stream_at(true, true);
    let s = client_stream_with_msg(&mut pair, client_ch);
    pair.drive();

    pair.client_send(client_ch, s).reset_at(ERROR, 60).unwrap();
    pair.drive_client();
    pair.client_send(client_ch, s).reset_at(ERROR, 30).unwrap();
    assert_eq!(
        pair.client_send(client_ch, s).reset_at(ERROR, 50),
        Err(ResetAtError::ReliableSizeTooLarge)
    );
    // Repeating the current reliable size sends nothing new
    pair.client_send(client_ch, s).reset_at(ERROR, 30).unwrap();
    pair.drive_client();
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .stats()
            .frame_tx
            .reset_stream_at,
        2
    );

    // The frame with the smaller reliable size overtakes the earlier one
    let inbound = &mut pair.server.inbound;
    let mut reordered = inbound.drain(..).collect::<Vec<_>>();
    reordered.reverse();
    inbound.extend(reordered);
    pair.drive();

    let (data, end, _) = server_read_all(&mut pair, server_ch, s);
    assert_eq!(data, MSG[..30]);
    assert_eq!(end, Err(ReadError::Reset(ERROR)));
    pair.drive();
    assert_eq!(pair.client_streams(client_ch).send_streams(), 0);
}

/// A plain reset after RESET_STREAM_AT gives up the reliable data
#[test]
fn reset_after_reset_at() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = connect_with_reset_stream_at(true, true);
    let s = client_stream_with_msg(&mut pair, client_ch);
    pair.client_send(client_ch, s).reset_at(ERROR, 60).unwrap();
    // The server gets the reliable data and the reset, but the client doesn't see the
    // acknowledgements yet
    pair.drive_client();
    pair.drive_server();

    assert!(
        pair.client_send(client_ch, s).reset(VarInt(43)).is_err(),
        "error code must not change"
    );
    pair.client_send(client_ch, s).reset(ERROR).unwrap();
    pair.drive();
    // The receiver read nothing before learning that nothing is reliable any more
    let (data, end, final_size) = server_read_all(&mut pair, server_ch, s);
    assert!(data.is_empty());
    assert_eq!(end, Err(ReadError::Reset(ERROR)));
    assert_eq!(final_size, Some(MSG.len() as u64));
    pair.drive();
    assert_eq!(pair.client_streams(client_ch).send_streams(), 0);

    // And RESET_STREAM_AT after a plain reset is refused
    let s = client_stream_with_msg(&mut pair, client_ch);
    pair.client_send(client_ch, s).reset(ERROR).unwrap();
    assert_eq!(
        pair.client_send(client_ch, s).reset_at(ERROR, 0),
        Err(ResetAtError::ClosedStream)
    );
}

/// A peer that didn't advertise `reset_stream_at` gets plain resets
#[test]
fn peer_without_reset_stream_at() {
    let _guard = subscribe();
    let mut transport = TransportConfig::default();
    transport.reset_stream_at(false);
    let mut config = client_config();
    config.transport_config(Arc::new(transport));
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect_with(config);
    assert!(
        !pair
            .server_conn_mut(server_ch)
            .peer_supports_reset_stream_at()
    );

    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    pair.server_send(server_ch, s).write(MSG).unwrap();
    assert_eq!(
        pair.server_send(server_ch, s).reset_at(ERROR, 10),
        Err(ResetAtError::Unsupported)
    );
    pair.server_send(server_ch, s).reset(ERROR).unwrap();
    pair.drive();
    let stats = pair.server_conn_mut(server_ch).stats();
    assert_eq!(stats.frame_tx.reset_stream, 1);
    assert_eq!(stats.frame_tx.reset_stream_at, 0);

    while pair.client_streams(client_ch).accept(Dir::Uni).is_some() {}
    let mut recv = pair.client_recv(client_ch, s);
    let mut chunks = recv.read(true).unwrap();
    assert_eq!(chunks.next(usize::MAX), Err(ReadError::Reset(ERROR)));
    let _ = chunks.finalize();
}

/// The receiver delivers exactly the data before the reliable size, then the reset
#[test]
fn receive_reliable_prefix() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = connect_with_reset_stream_at(true, true);
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    pair.server_send(server_ch, s).write(MSG).unwrap();
    pair.drive();
    // The client holds all of the data, unread, when the reset arrives
    pair.server_send(server_ch, s).reset_at(ERROR, 40).unwrap();
    pair.drive();

    while pair.client_streams(client_ch).accept(Dir::Uni).is_some() {}
    let mut recv = pair.client_recv(client_ch, s);
    // The reset isn't reported before the reliable data was read
    assert_eq!(recv.received_reset_with_final_size(), Ok(None));
    let mut chunks = recv.read(false).unwrap();
    let mut read = 0;
    let end = loop {
        match chunks.next(7) {
            Ok(Some(chunk)) => {
                assert!(chunk.offset + chunk.bytes.len() as u64 <= 40);
                read += chunk.bytes.len();
            }
            end => break end,
        }
    };
    assert_eq!(read, 40);
    assert_eq!(end, Err(ReadError::Reset(ERROR)));
    assert_eq!(chunks.reset_final_size(), Some(MSG.len() as u64));
    let _ = chunks.finalize();
}

/// The whole stream may be reliable; flow control still accounts for all of it
#[test]
fn whole_stream_reliable() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = connect_with_reset_stream_at(true, true);
    let s = client_stream_with_msg(&mut pair, client_ch);
    pair.client_send(client_ch, s)
        .reset_at(ERROR, MSG.len() as u64)
        .unwrap();
    pair.drive();
    let (data, end, final_size) = server_read_all(&mut pair, server_ch, s);
    assert_eq!(data, MSG);
    assert_eq!(end, Err(ReadError::Reset(ERROR)));
    assert_eq!(final_size, Some(MSG.len() as u64));
    pair.drive();
    assert_eq!(pair.client_streams(client_ch).send_streams(), 0);
    // No `Finished` event for a stream that was reset
    while let Some(event) = pair.client_conn_mut(client_ch).poll() {
        assert!(
            !matches!(event, Event::Stream(StreamEvent::Finished { .. })),
            "{event:?}"
        );
    }
}

/// Segment data that records when quinn drops it, as a writer's memory lease would
struct Lease(Arc<AtomicBool>, Vec<u8>);

impl AsRef<[u8]> for Lease {
    fn as_ref(&self) -> &[u8] {
        &self.1
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn leased(len: usize) -> (Bytes, Arc<AtomicBool>) {
    let dropped = Arc::new(AtomicBool::new(false));
    let bytes = Bytes::from_owner(Lease(dropped.clone(), vec![0xCD; len]));
    (bytes, dropped)
}

/// Chunks holding reliable data are held until acknowledged, the others are dropped at once
#[test]
fn reset_at_releases_abandoned_chunks() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = connect_with_reset_stream_at(true, true);
    const HEADER: usize = 16;
    const BODY: usize = 4000;
    const RELIABLE_SIZE: usize = HEADER + 100;
    let (header, header_dropped) = leased(HEADER);
    let (first, first_dropped) = leased(BODY);
    let (second, second_dropped) = leased(BODY);
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let written = pair
        .client_send(client_ch, s)
        .write_chunks(&mut [header, first, second])
        .unwrap();
    assert_eq!(written.bytes, HEADER + 2 * BODY);

    pair.client_send(client_ch, s)
        .reset_at(ERROR, RELIABLE_SIZE as u64)
        .unwrap();
    assert!(second_dropped.load(Ordering::Relaxed));
    assert!(!first_dropped.load(Ordering::Relaxed));
    assert!(!header_dropped.load(Ordering::Relaxed));

    pair.drive();
    let (data, end, _) = server_read_all(&mut pair, server_ch, s);
    assert_eq!(data.len(), RELIABLE_SIZE);
    assert_eq!(end, Err(ReadError::Reset(ERROR)));
    pair.drive();
    assert!(first_dropped.load(Ordering::Relaxed));
    assert!(header_dropped.load(Ordering::Relaxed));
}

/// Losing every packet keeps the reliable data and the reset alive until both get through
#[test]
fn reset_at_survives_loss() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = connect_with_reset_stream_at(true, true);
    let s = client_stream_with_msg(&mut pair, client_ch);
    pair.client_send(client_ch, s).reset_at(ERROR, 60).unwrap();
    // The first flight is lost
    pair.drive_client();
    pair.server.inbound.clear();
    pair.drive();

    let (data, end, final_size) = server_read_all(&mut pair, server_ch, s);
    assert_eq!(data, MSG[..60]);
    assert_eq!(end, Err(ReadError::Reset(ERROR)));
    assert_eq!(final_size, Some(MSG.len() as u64));
    pair.drive();
    assert_eq!(pair.client_streams(client_ch).send_streams(), 0);
}

/// Closing the connection while reliable data is in flight ends the reset quietly
///
/// The reliable data stays with the connection, and so in a writer's memory budget, until the
/// connection itself is dropped.
#[test]
fn close_during_reset_at() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = connect_with_reset_stream_at(true, true);
    let (chunk, dropped) = leased(MSG.len());
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s)
        .write_chunks(&mut [chunk])
        .unwrap();
    pair.client_send(client_ch, s).reset_at(ERROR, 60).unwrap();
    // The reliable data and the reset are lost
    pair.drive_client();
    pair.server.inbound.clear();

    pair.client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .close(pair.time, VarInt(7), Bytes::new());
    pair.drive();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::ConnectionLost { .. })
    );
    assert_eq!(
        pair.server_conn_mut(server_ch)
            .stats()
            .frame_rx
            .reset_stream_at,
        0,
        "the reset never got through"
    );
    assert!(!dropped.load(Ordering::Relaxed));
    pair.client.connections.remove(&client_ch);
    assert!(dropped.load(Ordering::Relaxed));
}

/// RESET_STREAM_AT may be sent in 0-RTT to a server remembered to support it
#[test]
fn reset_at_in_0rtt() {
    let _guard = subscribe();
    let mut transport = TransportConfig::default();
    transport.reset_stream_at(true);
    let mut pair = Pair::new(
        Default::default(),
        ServerConfig {
            transport: Arc::new(transport),
            ..server_config()
        },
    );
    pair.server.handle_incoming = Box::new(validate_incoming);
    let config = client_config();
    let client_ch = pair.begin_connect(config.clone());
    pair.drive();
    pair.server.assert_accept();
    pair.client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .close(pair.time, VarInt(0), [][..].into());
    pair.drive();

    pair.client.addr = SocketAddr::new(
        Ipv6Addr::LOCALHOST.into(),
        CLIENT_PORTS.lock().unwrap().next().unwrap(),
    );
    let client_ch = pair.begin_connect(config);
    assert!(pair.client_conn_mut(client_ch).has_0rtt());
    let s = client_stream_with_msg(&mut pair, client_ch);
    pair.client_send(client_ch, s).reset_at(ERROR, 60).unwrap();
    pair.drive();
    assert!(pair.client_conn_mut(client_ch).accepted_0rtt());

    let server_ch = pair.server.assert_accept();
    let (data, end, _) = server_read_all(&mut pair, server_ch, s);
    assert_eq!(data, MSG[..60]);
    assert_eq!(end, Err(ReadError::Reset(ERROR)));
}
